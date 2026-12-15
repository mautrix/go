// Copyright (c) 2020 Nikos Filippakis
// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"slices"
	"time"

	"go.mau.fi/util/exzerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

func (mach *OlmMachine) storeCrossSigningKeysResponse(ctx context.Context, resp *mautrix.RespQueryKeys, ownDeviceIDs []id.DeviceID, publishGen uint64) {
	ownUserID := mach.Client.UserID
	var ownEntries []mautrix.CrossSigningKeys
	for _, keyMap := range []map[id.UserID]mautrix.CrossSigningKeys{resp.MasterKeys, resp.SelfSigningKeys, resp.UserSigningKeys} {
		for userID, userKeys := range keyMap {
			if len(userKeys.Keys) == 0 {
				continue
			}
			if userID == ownUserID {
				ownEntries = append(ownEntries, userKeys)
				continue
			}
			mach.storeUserCrossSigningKeys(ctx, userID, userKeys, resp.DeviceKeys)
		}
	}
	if len(ownEntries) > 0 {
		mach.storeOwnCrossSigningKeys(ctx, ownEntries, ownDeviceIDs, resp, publishGen)
	} else if len(ownDeviceIDs) > 0 {
		for _, deviceID := range ownDeviceIDs {
			mach.storeDeviceSelfSignatures(ctx, ownUserID, deviceID, resp)
		}
	}
}

func (mach *OlmMachine) storeOwnCrossSigningKeys(ctx context.Context, ownEntries []mautrix.CrossSigningKeys, ownDeviceIDs []id.DeviceID, resp *mautrix.RespQueryKeys, publishGen uint64) {
	ownUserID := mach.Client.UserID
	log := mach.machOrContextLog(ctx).With().Stringer("user_id", ownUserID).Logger()

	mach.ownCrossSigningDBLock.Lock()
	defer mach.ownCrossSigningDBLock.Unlock()

	mach.crossSigningLock.Lock()
	if publishGen != mach.ownCrossSigningPublishGen {
		currentGen := mach.ownCrossSigningPublishGen
		mach.crossSigningLock.Unlock()
		log.Debug().
			Uint64("query_publish_gen", publishGen).
			Uint64("current_publish_gen", currentGen).
			Msg("Ignoring stale cross-signing keys response for own user")
		return
	}
	for _, userKeys := range ownEntries {
		for _, key := range userKeys.Keys {
			if mach.isSupersededOwnKeyLocked(key) {
				mach.crossSigningLock.Unlock()
				log.Debug().
					Stringer("key", key).
					Array("usages", exzerolog.ArrayOfStrs(userKeys.Usage)).
					Msg("Ignoring superseded cross-signing keys response for own user")
				return
			}
		}
	}
	mach.crossSigningLock.Unlock()

	hasOwnMaster := false
	allStored := true
	for _, userKeys := range ownEntries {
		if slices.Contains(userKeys.Usage, id.XSUsageMaster) {
			hasOwnMaster = true
		}
		if !mach.storeUserCrossSigningKeys(ctx, ownUserID, userKeys, resp.DeviceKeys) {
			allStored = false
		}
	}
	for _, deviceID := range ownDeviceIDs {
		mach.storeDeviceSelfSignatures(ctx, ownUserID, deviceID, resp)
	}

	var droppedUsage id.CrossSigningUsage
	var droppedKey id.Ed25519
	resetPubkeys := false

	mach.crossSigningLock.Lock()
	if publishGen != mach.ownCrossSigningPublishGen {
		mach.crossSigningLock.Unlock()
		return
	}
	if hasOwnMaster && allStored {
		mach.supersededOwnCrossSigning = nil
		mach.supersededOwnCrossSigningUntil = time.Time{}
	}
	if mach.CrossSigningKeys != nil {
		ownKeys := mach.CrossSigningKeys.PublicKeys()
		for _, userKeys := range ownEntries {
			for _, usage := range userKeys.Usage {
				var ownKey id.Ed25519
				switch usage {
				case id.XSUsageMaster:
					ownKey = ownKeys.MasterKey
				case id.XSUsageSelfSigning:
					ownKey = ownKeys.SelfSigningKey
				case id.XSUsageUserSigning:
					ownKey = ownKeys.UserSigningKey
				default:
					continue
				}
				if ownKey == "" {
					continue
				}
				if _, ok := userKeys.Keys[id.NewKeyID(id.KeyAlgorithmEd25519, ownKey.String())]; !ok {
					droppedUsage = usage
					droppedKey = ownKey
					mach.CrossSigningKeys = nil
					break
				}
			}
			if mach.CrossSigningKeys == nil {
				break
			}
		}
	}

	if mach.crossSigningPubkeys != nil || mach.crossSigningPubkeysFetched {
		resetPubkeys = true
		mach.crossSigningPubkeys = nil
		mach.crossSigningPubkeysFetched = false
	}
	mach.ownCrossSigningCacheGen++
	mach.crossSigningLock.Unlock()

	if droppedKey != "" {
		log.Warn().
			Str("usage", string(droppedUsage)).
			Stringer("private_key", droppedKey).
			Msg("Own cross-signing key changed, dropping cached private keys")
	}
	if resetPubkeys {
		log.Debug().Msg("Resetting internal cross-signing key cache")
	}
}

func (mach *OlmMachine) storeUserCrossSigningKeys(ctx context.Context, userID id.UserID, userKeys mautrix.CrossSigningKeys, deviceKeys map[id.UserID]map[id.DeviceID]mautrix.DeviceKeys) bool {
	if len(userKeys.Keys) == 0 {
		return true
	}
	allStored := true
	log := mach.machOrContextLog(ctx).With().Stringer("user_id", userID).Logger()
	currentKeys, err := mach.CryptoStore.GetCrossSigningKeys(ctx, userID)
	if err != nil {
		log.Error().Err(err).
			Msg("Error fetching current cross-signing keys of user")
	}
	for curKeyUsage, curKey := range currentKeys {
		log := log.With().Stringer("old_key", curKey.Key).Str("old_key_usage", string(curKeyUsage)).Logger()
		// got a new key with the same usage as an existing key
		if slices.Contains(userKeys.Usage, curKeyUsage) {
			if _, ok := userKeys.Keys[id.NewKeyID(id.KeyAlgorithmEd25519, curKey.Key.String())]; !ok {
				// old key is not in the new key map, so we drop signatures made by it
				if count, err := mach.CryptoStore.DropSignaturesByKey(ctx, userID, curKey.Key); err != nil {
					log.Error().Err(err).Msg("Error deleting old signatures made by user")
				} else {
					log.Debug().
						Int64("signature_count", count).
						Msg("Dropped signatures made by old key as it has been replaced")
				}
			}
		}
	}

	for _, key := range userKeys.Keys {
		log := log.With().Stringer("key", key).Array("usages", exzerolog.ArrayOfStrs(userKeys.Usage)).Logger()
		for _, usage := range userKeys.Usage {
			// Note: we store keys before verification, but that's fine because the presence of keys in the table
			// doesn't imply it's trusted. All code paths that want trusted keys will also check the signature table.
			// Also, PutCrossSigningKey will not overwrite the first seen key.
			log.Trace().Str("usage", string(usage)).Msg("Storing cross-signing key")
			if err = mach.CryptoStore.PutCrossSigningKey(ctx, userID, usage, key); err != nil {
				allStored = false
				log.Error().Err(err).Msg("Error storing cross-signing key")
			}
		}

		for signUserID, keySigs := range userKeys.Signatures {
			for signKeyID, signature := range keySigs {
				_, signKeyName := signKeyID.Parse()
				signingKey := id.Ed25519(signKeyName)
				log := log.With().
					Str("sign_key_id", signKeyID.String()).
					Str("signer_user_id", signUserID.String()).
					Str("signing_key", signingKey.String()).
					Logger()
				// if the signer is one of this user's own devices, find the key from the key ID
				if signUserID == userID {
					ownDeviceID := id.DeviceID(signKeyName)
					if ownDeviceKeys, ok := deviceKeys[userID][ownDeviceID]; ok {
						signingKey = ownDeviceKeys.Keys.GetEd25519(ownDeviceID)
						log.Trace().
							Str("device_id", signKeyName).
							Msg("Treating key name as device ID")
					}
				}
				if len(signingKey) != 43 {
					log.Trace().Msg("Cross-signing key has a signature from an unknown key")
					continue
				}

				log.Trace().Msg("Verifying cross-signing key signature")
				if verified, err := signatures.VerifySignatureJSON(userKeys, signUserID, signKeyName, signingKey); err != nil {
					log.Warn().Err(err).Msg("Error verifying cross-signing key signature")
				} else {
					if verified {
						log.Trace().Err(err).Msg("Cross-signing key signature verified")
						if signUserID == mach.Client.UserID && mach.isSupersededOwnKey(signingKey) {
							log.Debug().Msg("Ignoring signature made by superseded own cross-signing key")
							continue
						}
						err = mach.CryptoStore.PutSignature(ctx, userID, key, signUserID, signingKey, signature)
						if err != nil {
							log.Error().Err(err).Msg("Error storing cross-signing key signature")
						}
					} else {
						log.Warn().Err(err).Msg("Cross-siging key signature is invalid")
					}
				}
			}
		}
	}
	return allStored
}
