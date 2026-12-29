// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/rs/zerolog"
	"github.com/tidwall/gjson"
	"go.mau.fi/util/exmaps"
	"go.mau.fi/util/random"

	"maunium.net/go/mautrix/event"

	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// FetchEventFunc is a generic function signature that is used to fetch events by their ID.
// If the event cannot be found, nil should be returned.
type FetchEventFunc func(context.Context, id.EventID) (*pdu.PDU, error)

type ResolveOpts struct {
	// RoomVersion overrides the room version to use for this resolution.
	// If not supplied, will be inferred from the create event instead.
	RoomVersion id.RoomVersion
	// FetchEvent is a lambda to fetch a single event.
	// It should return a nil PDU if the event doesn't exist, and the error should only ever be non-nil if the event
	// could not be fetched due to an abnormal problem (such as database error).
	FetchEvent FetchEventFunc
	// FetchSigningKey fetches a signing key for a server name. Used primarily for verifying restricted joins.
	FetchSigningKey pdu.GetKeyFunc
}

var (
	ErrNoCreateEvent          = errors.New("room create event did not appear in unconflicted state map")
	ErrMissingCreateEvent     = errors.New("failed to fetch room create event")
	ErrUnsupportedRoomVersion = errors.New("unsupported room version")
)

type StateMap map[pdu.StateKey]id.EventID

// Resolve runs the state resolution v2 or v2.1 algorithm against the provided incoming states.
//
// Spec: https://spec.matrix.org/v1.17/rooms/v12/#state-resolution
//
// # Logging
//
// Resolve will emit logs via the standard zerolog.Logger returned by zerolog.Ctx on the ctx. All logs will be at
// debug or trace, and can consequently be used for performance measurements.
// In production, it is recommended a logger from zerolog.Nop is provided in order to avoid wasting compute cycles
// waiting for logging to flush.
func Resolve(ctx context.Context, incoming []StateMap, opts ResolveOpts) (final StateMap, err error) {
	now := time.Now()

	runID := random.String(6)
	logger := zerolog.Ctx(ctx).With().Str(zerolog.CallerFieldName, "stateres.Resolve").Str("run_id", runID).Logger()
	logger.Debug().
		Int("incoming_count", len(incoming)).
		Str("room_version", string(opts.RoomVersion)).
		Msg("Starting state resolution")
	defer func() {
		logger.Debug().
			Dur("elapsed_ms", time.Since(now)).
			Int("state_keys_len", len(final)).
			Msg("Finished state resolution")
	}()
	if opts.RoomVersion != id.RoomV0 {
		// Assert early here in case the override version isn't supported.
		// This is important if the conflict calculation algorithm changes in future.
		if err := assertSupportedAlgo(opts.RoomVersion); err != nil {
			return nil, err
		}
	}

	// First, calculate the full conflicted set.
	logger.Trace().Msg("Splitting conflicts")
	unconflicted, conflicted := splitConflicts(incoming)
	logger.Trace().
		Int("unconflicted_keys", len(unconflicted)).
		Int("conflicting_keys", len(conflicted)).
		Msg("Split conflicts")
	if len(conflicted) == 0 {
		// No conflicts, nothing to do.
		return unconflicted, nil
	}

	// Figure out what the create event is
	// This is used to determine the room version if not supplied,
	// but also serves as a good sanity check (create should always be unconflicted & known).
	createEventID, ok := unconflicted[pdu.StateKey{Type: event.StateCreate.Type}]
	if !ok {
		return nil, ErrNoCreateEvent
	}
	createEvent, err := opts.FetchEvent(ctx, createEventID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMissingCreateEvent, err)
	}
	if createEvent == nil {
		return nil, fmt.Errorf("%w: %s", ErrMissingCreateEvent, createEventID)
	}
	if opts.RoomVersion == "" {
		opts.RoomVersion = id.RoomVersion(cmp.Or(gjson.GetBytes(createEvent.Content, "room_version").Str, "1"))
	}
	if err := assertSupportedAlgo(opts.RoomVersion); err != nil {
		return nil, err
	}

	var conflictedSubgraph exmaps.Set[id.EventID]
	if opts.RoomVersion.StateResVersion() == id.StateResV2_1 {
		logger.Trace().Msg("Calculating conflicted state subgraph")
		conflictedSubgraph, err = conflictedStateSubgraph(ctx, conflicted.Flattened(), opts.FetchEvent)
		if err != nil {
			return nil, err
		}
		logger.Trace().Int("count", conflictedSubgraph.Size()).Msg("Calculated conflicted state subgraph")
	}

	logger.Trace().Int("state_set_count", len(incoming)).Msg("Calculating auth difference")
	authChainMemo := make(map[id.EventID][]id.EventID)
	authDiff, err := authDifference(ctx, incoming, opts.FetchEvent, authChainMemo)
	if err != nil {
		return nil, err
	}
	fullConflictedSet := exmaps.NewSetWithItems(authDiff)
	logger.Trace().Int("auth_diff_len", fullConflictedSet.Size()).Msg("Calculated auth difference")
	maps.Copy(fullConflictedSet, conflicted.Flattened())
	maps.Copy(fullConflictedSet, conflictedSubgraph)
	logger.Trace().
		Int("full_conflicted_set_len", fullConflictedSet.Size()).
		Msg("Calculated full conflicted set")

	// 1. Select the set X of all power events that appear in the full conflicted set.
	logger.Trace().Msg("Calculating conflicted power events")
	powerSet := make(exmaps.Set[id.EventID])
	for eventID := range fullConflictedSet {
		if powerSet.Has(eventID) {
			continue
		}
		evt, err := opts.FetchEvent(ctx, eventID)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch full conflicted set event: %w", err)
		}
		if evt == nil {
			fullConflictedSet.Remove(eventID)
			continue
		}
		if isPowerEvent(evt) {
			logger.Trace().Stringer("fcs_event_id", eventID).Msg("Power event in FCS")
			powerSet.Add(eventID)
		} else {
			logger.Trace().Stringer("fcs_event_id", eventID).Msg("Non-power event in FCS")
		}
	}
	// For each such power event P, enlarge X by adding the events in the auth chain of P which also belong to the
	// full conflicted set.
	for _, powerEventID := range powerSet.AsList() {
		chain, err := authChain(ctx, powerEventID, opts.FetchEvent, authChainMemo)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch auth chain for power event %s: %w", powerEventID, err)
		}
		for _, authEventID := range chain {
			if fullConflictedSet.Has(authEventID) {
				powerSet.Add(authEventID)
			}
		}
	}
	logger.Trace().Int("power_events_count", powerSet.Size()).Msg("Calculated conflicted power events")

	// 1. Sort X into a list using the reverse topological power ordering.
	logger.Trace().Msg("Performing reverse topological power sort on power events")
	sortedPowerEvents, err := ReverseTopologicalPowerSort(ctx, opts.RoomVersion, powerSet.AsList(), opts.FetchEvent)
	if err != nil {
		return nil, err
	}
	logger.Trace().Any("sorted_power_events", sortedPowerEvents).Msg("Sorted power events")

	// 2. Apply the iterative auth checks algorithm, starting from the unconflicted state map, to the list of events
	// from the previous step to get a partially resolved state.
	//
	// From v2.1:
	// 2. Apply the iterative auth checks algorithm, starting from an empty state map, to the list of events from the
	// previous step to get a partially resolved state.
	var state StateMap
	if opts.RoomVersion.StateResVersion() == id.StateResV2_1 {
		state = make(StateMap, len(unconflicted)) // the state after this will probably be of a similar size
	} else {
		state = maps.Clone(unconflicted)
	}

	logger.Trace().Msg("Calculating partial state")
	err = iterativeAuthChecks(ctx, sortedPowerEvents, state, &opts)
	if err != nil {
		return nil, err
	}
	currentPowerLevelsID := state[pdu.StateKey{Type: event.StatePowerLevels.Type}]
	var currentPowerLevels *pdu.PDU
	if currentPowerLevelsID != "" {
		currentPowerLevels, err = opts.FetchEvent(ctx, currentPowerLevelsID)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch current power levels: %w", err)
		}
	}
	logger.Trace().Stringer("current_power_levels_id", currentPowerLevelsID).Msg("Calculated partial state")

	// 3. Take all remaining events that weren’t picked in step 1 and order them by the mainline ordering based on the
	// power level in the partially resolved state obtained in step 2.
	leftOver := setDifference(fullConflictedSet, powerSet)
	logger.Trace().Int("left_over_len", leftOver.Size()).Msg("Ordering left over events")
	leftOverSorted, err := mainlineOrdering(ctx, leftOver.AsList(), currentPowerLevels, &opts)
	if err != nil {
		return nil, err
	}
	logger.Trace().Msg("Ordered left over events")

	// 4. Apply the iterative auth checks algorithm on the partial resolved state and the list of events from the
	// previous step.
	logger.Trace().Msg("Resolving full state")
	err = iterativeAuthChecks(ctx, leftOverSorted, state, &opts)
	if err != nil {
		return nil, err
	}
	logger.Trace().Msg("Resolved full state")

	// 5. Update the result by replacing any event with the event with the same key from the unconflicted state map,
	// if such an event exists, to get the final resolved state.
	maps.Copy(state, unconflicted)
	return state, nil
}

func assertSupportedAlgo(v id.RoomVersion) error {
	if !v.IsKnown() {
		return fmt.Errorf(
			"%w: unknow version %q", ErrUnsupportedRoomVersion, v,
		)
	}
	switch v.StateResVersion() {
	case id.StateResV2, id.StateResV2_1:
		return nil
	default:
		return fmt.Errorf(
			"%w %q, algorithm %d", ErrUnsupportedRoomVersion, v, v.StateResVersion(),
		)
	}
}
