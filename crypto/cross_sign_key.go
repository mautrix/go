// Copyright (c) 2020 Nikos Filippakis
// Copyright (c) 2023 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"fmt"
	"time"

	"go.mau.fi/util/jsonbytes"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

// CrossSigningKeysCache holds the three cross-signing keys for the current user.
type CrossSigningKeysCache struct {
	MasterKey      olm.PKSigning
	SelfSigningKey olm.PKSigning
	UserSigningKey olm.PKSigning
}

func (cskc *CrossSigningKeysCache) Seeds() CrossSigningSeeds {
	return CrossSigningSeeds{
		MasterKey:      cskc.MasterKey.Seed(),
		SelfSigningKey: cskc.SelfSigningKey.Seed(),
		UserSigningKey: cskc.UserSigningKey.Seed(),
	}
}

func (cskc *CrossSigningKeysCache) PublicKeys() *CrossSigningPublicKeysCache {
	var pub CrossSigningPublicKeysCache
	if cskc.MasterKey != nil {
		pub.MasterKey = cskc.MasterKey.PublicKey()
	}
	if cskc.SelfSigningKey != nil {
		pub.SelfSigningKey = cskc.SelfSigningKey.PublicKey()
	}
	if cskc.UserSigningKey != nil {
		pub.UserSigningKey = cskc.UserSigningKey.PublicKey()
	}
	return &pub
}

type CrossSigningSeeds struct {
	MasterKey      jsonbytes.UnpaddedURLBytes `json:"m.cross_signing.master"`
	SelfSigningKey jsonbytes.UnpaddedURLBytes `json:"m.cross_signing.self_signing"`
	UserSigningKey jsonbytes.UnpaddedURLBytes `json:"m.cross_signing.user_signing"`
}

func (css *CrossSigningSeeds) Decode() (keysCache CrossSigningKeysCache, err error) {
	if keysCache.MasterKey, err = olm.NewPKSigningFromSeed(css.MasterKey); err != nil {
		return
	}
	if keysCache.SelfSigningKey, err = olm.NewPKSigningFromSeed(css.SelfSigningKey); err != nil {
		return
	}
	if keysCache.UserSigningKey, err = olm.NewPKSigningFromSeed(css.UserSigningKey); err != nil {
		return
	}
	return
}

func (mach *OlmMachine) GetCrossSigningKeys() *CrossSigningKeysCache {
	mach.crossSigningLock.Lock()
	defer mach.crossSigningLock.Unlock()
	return mach.CrossSigningKeys
}

func (mach *OlmMachine) ExportCrossSigningKeys() CrossSigningSeeds {
	csKeys := mach.GetCrossSigningKeys()
	if csKeys == nil {
		return CrossSigningSeeds{}
	}
	return csKeys.Seeds()
}

const supersededOwnCrossSigningTTL = 2 * time.Minute

func (mach *OlmMachine) ImportCrossSigningKeys(keys CrossSigningSeeds) (err error) {
	keysCache, err := keys.Decode()
	if err != nil {
		return err
	}

	mach.Log.Debug().
		Str("master", keysCache.MasterKey.PublicKey().String()).
		Str("self_signing", keysCache.SelfSigningKey.PublicKey().String()).
		Str("user_signing", keysCache.UserSigningKey.PublicKey().String()).
		Msg("Imported own cross-signing keys")

	mach.crossSigningLock.Lock()
	mach.CrossSigningKeys = &keysCache
	mach.crossSigningPubkeys = keysCache.PublicKeys()
	mach.crossSigningPubkeysFetched = true
	delete(mach.supersededOwnCrossSigning, keysCache.MasterKey.PublicKey())
	delete(mach.supersededOwnCrossSigning, keysCache.SelfSigningKey.PublicKey())
	delete(mach.supersededOwnCrossSigning, keysCache.UserSigningKey.PublicKey())
	mach.ownCrossSigningCacheGen++
	mach.crossSigningLock.Unlock()
	return
}

func (mach *OlmMachine) isSupersededOwnKeyLocked(key id.Ed25519) bool {
	if key == "" || len(mach.supersededOwnCrossSigning) == 0 {
		return false
	}
	if !mach.supersededOwnCrossSigningUntil.IsZero() && time.Now().After(mach.supersededOwnCrossSigningUntil) {
		mach.supersededOwnCrossSigning = nil
		mach.supersededOwnCrossSigningUntil = time.Time{}
		return false
	}
	_, superseded := mach.supersededOwnCrossSigning[key]
	return superseded
}

func (mach *OlmMachine) isSupersededOwnKey(key id.Ed25519) bool {
	if key == "" {
		return false
	}
	mach.crossSigningLock.Lock()
	_, superseded := mach.supersededOwnCrossSigning[key]
	mach.crossSigningLock.Unlock()
	return superseded
}

func (mach *OlmMachine) hasSupersededOwnPubkeys(pubkeys *CrossSigningPublicKeysCache) bool {
	if pubkeys == nil {
		return false
	}
	mach.crossSigningLock.Lock()
	superseded := mach.isSupersededOwnKeyLocked(pubkeys.MasterKey) ||
		mach.isSupersededOwnKeyLocked(pubkeys.SelfSigningKey) ||
		mach.isSupersededOwnKeyLocked(pubkeys.UserSigningKey)
	mach.crossSigningLock.Unlock()
	return superseded
}

// GenerateCrossSigningKeys generates new cross-signing keys.
func (mach *OlmMachine) GenerateCrossSigningKeys() (*CrossSigningKeysCache, error) {
	var keysCache CrossSigningKeysCache
	var err error
	if keysCache.MasterKey, err = olm.NewPKSigning(); err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}
	if keysCache.SelfSigningKey, err = olm.NewPKSigning(); err != nil {
		return nil, fmt.Errorf("failed to generate self-signing key: %w", err)
	}
	if keysCache.UserSigningKey, err = olm.NewPKSigning(); err != nil {
		return nil, fmt.Errorf("failed to generate user-signing key: %w", err)
	}
	mach.Log.Debug().
		Str("master", keysCache.MasterKey.PublicKey().String()).
		Str("self_signing", keysCache.SelfSigningKey.PublicKey().String()).
		Str("user_signing", keysCache.UserSigningKey.PublicKey().String()).
		Msg("Generated cross-signing keys")
	return &keysCache, nil
}

// PublishCrossSigningKeys signs and uploads the public keys of the given cross-signing keys to the server.
func (mach *OlmMachine) PublishCrossSigningKeys(ctx context.Context, keys *CrossSigningKeysCache, uiaCallback mautrix.UIACallback) error {
	userID := mach.Client.UserID
	masterKeyID := id.NewKeyID(id.KeyAlgorithmEd25519, keys.MasterKey.PublicKey().String())
	masterKey := mautrix.CrossSigningKeys{
		UserID: userID,
		Usage:  []id.CrossSigningUsage{id.XSUsageMaster},
		Keys: map[id.KeyID]id.Ed25519{
			masterKeyID: keys.MasterKey.PublicKey(),
		},
	}
	masterSig, err := mach.account.SignJSON(masterKey)
	if err != nil {
		return fmt.Errorf("failed to sign master key: %w", err)
	}
	masterKey.Signatures = signatures.NewSingleSignature(userID, id.KeyAlgorithmEd25519, mach.Client.DeviceID.String(), masterSig)

	selfKey := mautrix.CrossSigningKeys{
		UserID: userID,
		Usage:  []id.CrossSigningUsage{id.XSUsageSelfSigning},
		Keys: map[id.KeyID]id.Ed25519{
			id.NewKeyID(id.KeyAlgorithmEd25519, keys.SelfSigningKey.PublicKey().String()): keys.SelfSigningKey.PublicKey(),
		},
	}
	selfSig, err := keys.MasterKey.SignJSON(selfKey)
	if err != nil {
		return fmt.Errorf("failed to sign self-signing key: %w", err)
	}
	selfKey.Signatures = signatures.NewSingleSignature(userID, id.KeyAlgorithmEd25519, keys.MasterKey.PublicKey().String(), selfSig)

	userKey := mautrix.CrossSigningKeys{
		UserID: userID,
		Usage:  []id.CrossSigningUsage{id.XSUsageUserSigning},
		Keys: map[id.KeyID]id.Ed25519{
			id.NewKeyID(id.KeyAlgorithmEd25519, keys.UserSigningKey.PublicKey().String()): keys.UserSigningKey.PublicKey(),
		},
	}
	userSig, err := keys.MasterKey.SignJSON(userKey)
	if err != nil {
		return fmt.Errorf("failed to sign user-signing key: %w", err)
	}
	userKey.Signatures = signatures.NewSingleSignature(userID, id.KeyAlgorithmEd25519, keys.MasterKey.PublicKey().String(), userSig)

	prePublishKeys := make(map[id.Ed25519]struct{})
	if preDBKeys, preDBErr := mach.CryptoStore.GetCrossSigningKeys(ctx, userID); preDBErr != nil {
		mach.machOrContextLog(ctx).Error().Err(preDBErr).
			Stringer("user_id", userID).
			Msg("Error fetching current cross-signing keys before publishing new keys")
	} else {
		for _, curKey := range preDBKeys {
			if curKey.Key != "" {
				prePublishKeys[curKey.Key] = struct{}{}
			}
		}
	}
	mach.crossSigningLock.Lock()
	if mach.CrossSigningKeys != nil {
		prev := mach.CrossSigningKeys.PublicKeys()
		for _, prevKey := range []id.Ed25519{prev.MasterKey, prev.SelfSigningKey, prev.UserSigningKey} {
			if prevKey != "" {
				prePublishKeys[prevKey] = struct{}{}
			}
		}
	}
	if mach.crossSigningPubkeys != nil {
		for _, prevKey := range []id.Ed25519{mach.crossSigningPubkeys.MasterKey, mach.crossSigningPubkeys.SelfSigningKey, mach.crossSigningPubkeys.UserSigningKey} {
			if prevKey != "" {
				prePublishKeys[prevKey] = struct{}{}
			}
		}
	}
	mach.crossSigningLock.Unlock()

	err = mach.Client.UploadCrossSigningKeys(ctx, &mautrix.UploadCrossSigningKeysReq[any]{
		Master:      masterKey,
		SelfSigning: selfKey,
		UserSigning: userKey,
	}, uiaCallback)
	if err != nil {
		return err
	}

	mach.ownCrossSigningDBLock.Lock()
	defer mach.ownCrossSigningDBLock.Unlock()

	newKeySet := map[id.Ed25519]struct{}{
		keys.MasterKey.PublicKey():      {},
		keys.SelfSigningKey.PublicKey(): {},
		keys.UserSigningKey.PublicKey(): {},
	}
	superseded := make(map[id.Ed25519]struct{}, len(prePublishKeys))
	for oldKey := range prePublishKeys {
		if _, isNew := newKeySet[oldKey]; !isNew {
			superseded[oldKey] = struct{}{}
		}
	}

	newPubkeys := keys.PublicKeys()
	mach.crossSigningLock.Lock()
	if len(superseded) > 0 {
		mach.supersededOwnCrossSigning = superseded
		mach.supersededOwnCrossSigningUntil = time.Now().Add(supersededOwnCrossSigningTTL)
	} else {
		mach.supersededOwnCrossSigning = nil
		mach.supersededOwnCrossSigningUntil = time.Time{}
	}
	if mach.CrossSigningKeys != nil && *mach.CrossSigningKeys.PublicKeys() != *newPubkeys {
		mach.CrossSigningKeys = nil
	}
	mach.crossSigningPubkeys = nil
	mach.crossSigningPubkeysFetched = false
	mach.ownCrossSigningPublishGen++
	commitGen := mach.ownCrossSigningPublishGen
	mach.ownCrossSigningCacheGen++
	mach.crossSigningLock.Unlock()

	for oldKey := range superseded {
		if _, err := mach.CryptoStore.DropSignaturesByKey(ctx, userID, oldKey); err != nil {
			mach.machOrContextLog(ctx).Error().Err(err).
				Stringer("user_id", userID).
				Stringer("old_key", oldKey).
				Msg("Error deleting old signatures made by replaced cross-signing key")
		}
	}

	if err := mach.CryptoStore.PutCrossSigningKey(ctx, userID, id.XSUsageMaster, keys.MasterKey.PublicKey()); err != nil {
		return fmt.Errorf("error storing master key in crypto store: %w", err)
	}
	if err := mach.CryptoStore.PutCrossSigningKey(ctx, userID, id.XSUsageSelfSigning, keys.SelfSigningKey.PublicKey()); err != nil {
		return fmt.Errorf("error storing self-signing key in crypto store: %w", err)
	}
	if err := mach.CryptoStore.PutCrossSigningKey(ctx, userID, id.XSUsageUserSigning, keys.UserSigningKey.PublicKey()); err != nil {
		return fmt.Errorf("error storing user-signing key in crypto store: %w", err)
	}
	if err := mach.CryptoStore.PutSignature(ctx, userID, keys.MasterKey.PublicKey(), userID, mach.account.SigningKey(), masterSig); err != nil {
		return fmt.Errorf("error storing signature of master key by device signing key in crypto store: %w", err)
	}
	if err := mach.CryptoStore.PutSignature(ctx, userID, keys.SelfSigningKey.PublicKey(), userID, keys.MasterKey.PublicKey(), selfSig); err != nil {
		return fmt.Errorf("error storing signature of self-signing key by master key in crypto store: %w", err)
	}
	if err := mach.CryptoStore.PutSignature(ctx, userID, keys.UserSigningKey.PublicKey(), userID, keys.MasterKey.PublicKey(), userSig); err != nil {
		return fmt.Errorf("error storing signature of user-signing key by master key in crypto store: %w", err)
	}

	mach.crossSigningLock.Lock()
	if mach.ownCrossSigningPublishGen == commitGen {
		mach.CrossSigningKeys = keys
		mach.crossSigningPubkeys = keys.PublicKeys()
		mach.crossSigningPubkeysFetched = true
		mach.ownCrossSigningCacheGen++
	}
	mach.crossSigningLock.Unlock()

	return nil
}
