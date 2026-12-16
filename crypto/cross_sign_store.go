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

	"go.mau.fi/util/exsync"
	"go.mau.fi/util/exzerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

func (mach *OlmMachine) storeCrossSigningKeys(ctx context.Context, crossSigningKeys map[id.UserID]mautrix.CrossSigningKeys, deviceKeys map[id.UserID]map[id.DeviceID]mautrix.DeviceKeys, publishCounter uint64) {
	log := mach.machOrContextLog(ctx)
	for userID, userKeys := range crossSigningKeys {
		var unlockFn func()
		log := log.With().Stringer("user_id", userID).Logger()
		if userID == mach.Client.UserID {
			mach.crossSigningLock.Lock()
			unlockFn = exsync.SimpleOnceFunc(mach.crossSigningLock.Unlock)
			defer unlockFn()
		}
		if userID == mach.Client.UserID && mach.ownCrossSigningPublishCounter.Load() != publishCounter {
			log.Debug().Msg("Ignoring own cross-signing keys from query that started before new keys were published")
			continue
		}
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

		if ownPrivateKeys := mach.getCrossSigningKeysUnlocked(); userID == mach.Client.UserID && ownPrivateKeys != nil {
			ownKeys := ownPrivateKeys.PublicKeys()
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
				if _, ok := userKeys.Keys[id.NewKeyID(id.KeyAlgorithmEd25519, ownKey.String())]; !ok {
					log.Warn().
						Str("usage", string(usage)).
						Stringer("private_key", ownKey).
						Msg("Own cross-signing key changed, dropping cached private keys")
					mach.setCrossSigningKeysUnlocked(nil)
					break
				}
			}
		}

		// Clear internal cache so that it refreshes from crypto store
		if userID == mach.Client.UserID && mach.crossSigningPubkeys != nil {
			log.Debug().Msg("Resetting internal cross-signing key cache")
			mach.crossSigningPubkeys = nil
			mach.crossSigningPubkeysFetched = false
		}
		if unlockFn != nil {
			unlockFn()
		}
	}
}
