/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package externalsecret

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"

	v1 "k8s.io/api/core/v1"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	genv1alpha1 "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	"github.com/external-secrets/external-secrets/pkg/controllers/secretstore"
	"github.com/external-secrets/external-secrets/pkg/tracing"
	"github.com/external-secrets/external-secrets/runtime/decoding"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
	"github.com/external-secrets/external-secrets/runtime/statemanager"

	// Loading registered generators.
	_ "github.com/external-secrets/external-secrets/pkg/register"
)

// GetProviderSecretData returns the provider's secret data with the provided ExternalSecret.
func (r *Reconciler) GetProviderSecretData(ctx context.Context, externalSecret *esv1.ExternalSecret) (providerData map[string][]byte, err error) {
	ctx, span := tracing.Start(ctx, spanGetProviderData)
	defer func() { tracing.End(span, err) }()

	// We MUST NOT create multiple instances of a provider client (mostly due to limitations with GCP)
	// Clientmanager keeps track of the client instances
	// that are created during the fetching process and closes clients
	// if needed.
	mgr := secretstore.NewManager(r.providerClient(), r.ControllerClass, r.EnableFloodGate)
	defer func() {
		_ = mgr.Close(ctx)
	}()

	// statemanager takes care of managing the state of the generators.
	// Since ExternalSecrets can have multiple generators, we need to keep track of the state of each generator
	// and if one fails we need to rollback all generated values from this iteration.
	var genState *statemanager.Manager
	if r.EnableGeneratorState {
		genState = statemanager.New(ctx, r.Client, r.Scheme, externalSecret.Namespace, externalSecret,
			statemanager.WithOwnerKeyIndex(r.generatorStateIndexEnabled))
		defer func() {
			// NoSecretErr does not make sense for the generator state.
			// A generator is expected to always generate a secret.
			// If it doesn't, it should return an error.
			// If the error is NoSecretErr, we should commit the generator state.
			if err != nil && !errors.Is(err, esv1.NoSecretErr) {
				if rollBackErr := genState.Rollback(); rollBackErr != nil {
					r.Log.Error(rollBackErr, "error rolling back generator state")
				}
				return
			}
			if commitErr := genState.Commit(); commitErr != nil {
				r.Log.Error(commitErr, "error committing generator state")
				// At this point the original error can only be a NoSecretErr
				// but we should return the commit error here as it's more important.
				err = commitErr
			}
		}()
	}
	providerData = make(map[string][]byte)
	for i, remoteRef := range externalSecret.Spec.DataFrom {
		var secretMap map[string][]byte

		if remoteRef.Find != nil {
			secretMap, err = r.handleFindAllSecrets(ctx, externalSecret, remoteRef, mgr, genState, i)
			if err != nil {
				err = fmt.Errorf("error processing spec.dataFrom[%d].find, err: %w", i, err)
			}
		} else if remoteRef.Extract != nil {
			secretMap, err = r.handleExtractSecrets(ctx, externalSecret, remoteRef, mgr, genState, i)
			if err != nil {
				err = fmt.Errorf("error processing spec.dataFrom[%d].extract, err: %w", i, err)
			}
		} else if remoteRef.SourceRef != nil && remoteRef.SourceRef.GeneratorRef != nil {
			secretMap, err = r.handleGenerateSecrets(ctx, externalSecret.Namespace, remoteRef, i, genState)
			if err != nil {
				err = fmt.Errorf("error processing spec.dataFrom[%d].sourceRef.generatorRef, err: %w", i, err)
			}
		}

		if errors.Is(err, esv1.NoSecretErr) && externalSecret.Spec.Target.DeletionPolicy != esv1.DeletionPolicyRetain {
			r.recorder.Eventf(externalSecret, v1.EventTypeNormal, esv1.ReasonMissingProviderSecret, eventMissingProviderSecret, i)
			continue
		}
		if err != nil {
			return nil, err
		}

		providerData = esutils.MergeByteMap(providerData, secretMap)
	}

	if err := r.handleAllSecretData(ctx, externalSecret, providerData, mgr); err != nil {
		return nil, err
	}

	return providerData, nil
}

const maxConcurrentSecretFetches = 4

type resolvedStoreKey struct {
	kind string
	name string
}

type dataFetchKey struct {
	store              resolvedStoreKey
	key                string
	metadataPolicy     esv1.ExternalSecretMetadataPolicy
	property           string
	version            string
	conversionStrategy esv1.ExternalSecretConversionStrategy
}

type fetchedSecretResult struct {
	data []byte
	err  error
}

func resolveDataStoreKey(defaultRef esv1.SecretStoreRef, sourceRef *esv1.StoreSourceRef) resolvedStoreKey {
	ref := defaultRef
	if sourceRef != nil {
		ref = sourceRef.SecretStoreRef
	}
	kind := ref.Kind
	if kind == "" {
		kind = esv1.SecretStoreKind
	}
	return resolvedStoreKey{kind: kind, name: ref.Name}
}

func makeDataFetchKey(store resolvedStoreKey, remoteRef esv1.ExternalSecretDataRemoteRef) dataFetchKey {
	return dataFetchKey{
		store:              store,
		key:                remoteRef.Key,
		metadataPolicy:     remoteRef.MetadataPolicy,
		property:           remoteRef.Property,
		version:            remoteRef.Version,
		conversionStrategy: remoteRef.ConversionStrategy,
	}
}

func (r *Reconciler) handleAllSecretData(
	ctx context.Context,
	externalSecret *esv1.ExternalSecret,
	providerData map[string][]byte,
	mgr *secretstore.Manager,
) error {
	dataRefs := externalSecret.Spec.Data
	if len(dataRefs) == 0 {
		return nil
	}
	if len(dataRefs) == 1 {
		secretRef := dataRefs[0]
		err := r.handleSecretData(ctx, externalSecret, secretRef, providerData, mgr)
		if errors.Is(err, esv1.NoSecretErr) && externalSecret.Spec.Target.DeletionPolicy != esv1.DeletionPolicyRetain {
			r.recorder.Eventf(externalSecret, v1.EventTypeNormal, esv1.ReasonMissingProviderSecret, eventMissingProviderSecretKey, 0, secretRef.RemoteRef.Key)
			return nil
		}
		if err != nil {
			return fmt.Errorf("error processing spec.data[%d] (key: %s), err: %w", 0, secretRef.RemoteRef.Key, err)
		}
		return nil
	}

	fetched := make(map[dataFetchKey]fetchedSecretResult, len(dataRefs))
	consumed := make(map[dataFetchKey]bool, len(dataRefs))

	for batchStart := 0; batchStart < len(dataRefs); {
		storeKey := resolveDataStoreKey(externalSecret.Spec.SecretStoreRef, dataRefs[batchStart].SourceRef)
		batchEnd := batchStart + 1
		for batchEnd < len(dataRefs) && resolveDataStoreKey(externalSecret.Spec.SecretStoreRef, dataRefs[batchEnd].SourceRef) == storeKey {
			batchEnd++
		}

		type pendingItem struct {
			key       dataFetchKey
			remoteRef esv1.ExternalSecretDataRemoteRef
		}
		var pending []pendingItem
		firstPendingIdx := -1
		seenPending := make(map[dataFetchKey]struct{}, batchEnd-batchStart)
		for i := batchStart; i < batchEnd; i++ {
			fk := makeDataFetchKey(storeKey, dataRefs[i].RemoteRef)
			if _, ok := fetched[fk]; ok {
				continue
			}
			if _, ok := seenPending[fk]; ok {
				continue
			}
			if firstPendingIdx == -1 {
				firstPendingIdx = i
			}
			seenPending[fk] = struct{}{}
			pending = append(pending, pendingItem{
				key:       fk,
				remoteRef: dataRefs[i].RemoteRef,
			})
		}

		var secretClient esv1.SecretsClient
		if len(pending) > 0 {
			var err error
			secretClient, err = mgr.Get(ctx, externalSecret.Spec.SecretStoreRef, externalSecret.Namespace, toStoreGenSourceRef(dataRefs[firstPendingIdx].SourceRef))
			if err != nil {
				if errors.Is(err, esv1.NoSecretErr) && externalSecret.Spec.Target.DeletionPolicy != esv1.DeletionPolicyRetain {
					for _, item := range pending {
						fetched[item.key] = fetchedSecretResult{err: err}
					}
				} else {
					return fmt.Errorf("error processing spec.data[%d] (key: %s), err: %w", firstPendingIdx, dataRefs[firstPendingIdx].RemoteRef.Key, err)
				}
			}

			batchSourceRef := toStoreGenSourceRef(dataRefs[firstPendingIdx].SourceRef)
			concurrentClient, ok := secretClient.(esv1.ConcurrentSecretsClient)
			if err == nil && ok && concurrentClient.SupportsConcurrentReads() && len(pending) > 1 {
				results := make([]fetchedSecretResult, len(pending))
				workers := min(len(pending), maxConcurrentSecretFetches)
				sem := make(chan struct{}, workers)
				var wg sync.WaitGroup
				for slot, item := range pending {
					sem <- struct{}{}
					wg.Add(1)
					go func(idx int, ref esv1.ExternalSecretDataRemoteRef) {
						callCtx, span := startProviderSpan(ctx, providerOpGetSecret, externalSecret.Spec.SecretStoreRef, batchSourceRef, ref.Key)
						var data []byte
						var fetchErr error
						defer func() {
							if rec := recover(); rec != nil {
								fetchErr = fmt.Errorf("panic fetching secret %s: %v", ref.Key, rec)
								results[idx] = fetchedSecretResult{err: fetchErr}
							}
							tracing.End(span, fetchErr)
							<-sem
							wg.Done()
						}()
						data, fetchErr = secretClient.GetSecret(callCtx, ref)
						results[idx] = fetchedSecretResult{data: data, err: fetchErr}
					}(slot, item.remoteRef)
				}
				wg.Wait()
				for slot, item := range pending {
					fetched[item.key] = results[slot]
				}
			}
		}

		for i := batchStart; i < batchEnd; i++ {
			secretRef := dataRefs[i]
			fk := makeDataFetchKey(storeKey, secretRef.RemoteRef)
			res, ok := fetched[fk]
			if !ok {
				callCtx, span := startProviderSpan(ctx, providerOpGetSecret, externalSecret.Spec.SecretStoreRef, toStoreGenSourceRef(secretRef.SourceRef), secretRef.RemoteRef.Key)
				data, fetchErr := secretClient.GetSecret(callCtx, secretRef.RemoteRef)
				tracing.End(span, fetchErr)
				res = fetchedSecretResult{data: data, err: fetchErr}
				fetched[fk] = res
			}
			if err := r.applyFetchedSecretData(externalSecret, i, secretRef, res, consumed[fk], providerData); err != nil {
				return err
			}
			consumed[fk] = true
		}

		batchStart = batchEnd
	}

	return nil
}

func (r *Reconciler) applyFetchedSecretData(
	externalSecret *esv1.ExternalSecret,
	index int,
	secretRef esv1.ExternalSecretData,
	res fetchedSecretResult,
	alreadyConsumed bool,
	providerData map[string][]byte,
) error {
	if res.err != nil {
		if errors.Is(res.err, esv1.NoSecretErr) && externalSecret.Spec.Target.DeletionPolicy != esv1.DeletionPolicyRetain {
			r.recorder.Eventf(externalSecret, v1.EventTypeNormal, esv1.ReasonMissingProviderSecret, eventMissingProviderSecretKey, index, secretRef.RemoteRef.Key)
			return nil
		}
		return fmt.Errorf("error processing spec.data[%d] (key: %s), err: %w", index, secretRef.RemoteRef.Key, res.err)
	}

	raw := res.data
	if alreadyConsumed {
		raw = slices.Clone(raw)
	}
	secretData, err := decoding.Decode(secretRef.RemoteRef.DecodingStrategy, raw)
	if err != nil {
		return fmt.Errorf("error processing spec.data[%d] (key: %s), err: %w", index, secretRef.RemoteRef.Key, fmt.Errorf(errDecode, secretRef.RemoteRef.DecodingStrategy, err))
	}
	if err := validateFetchedSecretValue(secretRef.RemoteRef.NullBytePolicy, secretRef.SecretKey, secretData); err != nil {
		return fmt.Errorf("error processing spec.data[%d] (key: %s), err: %w", index, secretRef.RemoteRef.Key, err)
	}

	providerData[secretRef.SecretKey] = secretData
	return nil
}

func (r *Reconciler) handleSecretData(ctx context.Context, externalSecret *esv1.ExternalSecret, secretRef esv1.ExternalSecretData, providerData map[string][]byte, cmgr *secretstore.Manager) error {
	client, err := cmgr.Get(ctx, externalSecret.Spec.SecretStoreRef, externalSecret.Namespace, toStoreGenSourceRef(secretRef.SourceRef))
	if err != nil {
		return err
	}

	// get a single secret from the store
	callCtx, span := startProviderSpan(ctx, providerOpGetSecret, externalSecret.Spec.SecretStoreRef, toStoreGenSourceRef(secretRef.SourceRef), secretRef.RemoteRef.Key)
	secretData, err := client.GetSecret(callCtx, secretRef.RemoteRef)
	tracing.End(span, err)
	if err != nil {
		return err
	}

	// decode the secret if needed
	secretData, err = decoding.Decode(secretRef.RemoteRef.DecodingStrategy, secretData)
	if err != nil {
		return fmt.Errorf(errDecode, secretRef.RemoteRef.DecodingStrategy, err)
	}
	if err := validateFetchedSecretValue(secretRef.RemoteRef.NullBytePolicy, secretRef.SecretKey, secretData); err != nil {
		return err
	}

	// store the secret data
	providerData[secretRef.SecretKey] = secretData

	return nil
}

func toStoreGenSourceRef(ref *esv1.StoreSourceRef) *esv1.StoreGeneratorSourceRef {
	if ref == nil {
		return nil
	}
	return &esv1.StoreGeneratorSourceRef{
		SecretStoreRef: &ref.SecretStoreRef,
	}
}

func (r *Reconciler) handleGenerateSecrets(
	ctx context.Context,
	namespace string,
	remoteRef esv1.ExternalSecretDataFromRemoteRef,
	i int,
	generatorState *statemanager.Manager,
) (map[string][]byte, error) {
	impl, generatorResource, err := resolvers.GeneratorRef(ctx, r.Client, r.Scheme, namespace, remoteRef.SourceRef.GeneratorRef)
	if err != nil {
		return nil, err
	}
	unmanaged, err := shouldSkipGenerator(r, generatorResource)
	if err != nil {
		return nil, err
	}
	if unmanaged {
		return nil, fmt.Errorf("can not reference unmanaged generator %q", remoteRef.SourceRef.GeneratorRef.Name)
	}
	var latestState *genv1alpha1.GeneratorState
	if generatorState != nil {
		latestState, err = generatorState.GetLatestState(generatorStateKey(i))
		if err != nil {
			return nil, fmt.Errorf("unable to get latest state: %w", err)
		}
	}
	callCtx, span := startGeneratorSpan(esutils.WithoutRequestFreshness(ctx), remoteRef.SourceRef.GeneratorRef)
	secretMap, newState, err := impl.Generate(callCtx, generatorResource, r.Client, namespace)
	tracing.End(span, err)
	if err != nil {
		return nil, fmt.Errorf(errGenerate, err)
	}
	if latestState != nil {
		if generatorState != nil {
			generatorState.EnqueueMoveStateToGC(generatorStateKey(i))
		}
	}
	if generatorState != nil {
		generatorState.EnqueueSetLatest(ctx, generatorStateKey(i), namespace, generatorResource, impl, newState)
	}
	// rewrite the keys if needed
	secretMap, err = esutils.RewriteMap(remoteRef.Rewrite, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errRewrite, err)
	}

	// validate the keys
	err = esutils.ValidateKeys(r.Log, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errInvalidKeys, err)
	}

	return secretMap, err
}

// We're using the index of the generator as the key for the generator state
// this is because we can have multiple generators in the same ExternalSecret
// and we need to keep track of the state of each generator.
func generatorStateKey(i int) string {
	return strconv.Itoa(i)
}

func (r *Reconciler) handleExtractSecrets(
	ctx context.Context,
	externalSecret *esv1.ExternalSecret,
	remoteRef esv1.ExternalSecretDataFromRemoteRef,
	cmgr *secretstore.Manager,
	genState *statemanager.Manager,
	i int,
) (map[string][]byte, error) {
	client, err := cmgr.Get(ctx, externalSecret.Spec.SecretStoreRef, externalSecret.Namespace, remoteRef.SourceRef)
	if err != nil {
		return nil, err
	}

	// get multiple secrets from the store
	callCtx, span := startProviderSpan(ctx, providerOpGetSecretMap, externalSecret.Spec.SecretStoreRef, remoteRef.SourceRef, remoteRef.Extract.Key)
	secretMap, err := client.GetSecretMap(callCtx, *remoteRef.Extract)
	tracing.End(span, err)
	if err != nil {
		return nil, err
	}

	// rewrite the keys if needed
	secretMap, err = esutils.RewriteMap(remoteRef.Rewrite, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errRewrite, err)
	}
	if len(remoteRef.Rewrite) == 0 {
		secretMap, err = esutils.ConvertKeys(remoteRef.Extract.ConversionStrategy, secretMap)
		if err != nil {
			return nil, fmt.Errorf(errConvert, remoteRef.Extract.ConversionStrategy, err)
		}
	}

	// validate the keys
	err = esutils.ValidateKeys(r.Log, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errInvalidKeys, err)
	}

	// decode the secrets if needed
	secretMap, err = decoding.DecodeMap(remoteRef.Extract.DecodingStrategy, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errDecode, remoteRef.Extract.DecodingStrategy, err)
	}
	if err := validateFetchedSecretMap(remoteRef.Extract.NullBytePolicy, secretMap); err != nil {
		return nil, err
	}
	if genState != nil {
		genState.EnqueueFlagLatestStateForGC(generatorStateKey(i))
	}
	return secretMap, nil
}

func (r *Reconciler) handleFindAllSecrets(
	ctx context.Context,
	externalSecret *esv1.ExternalSecret,
	remoteRef esv1.ExternalSecretDataFromRemoteRef,
	cmgr *secretstore.Manager,
	genState *statemanager.Manager,
	i int,
) (map[string][]byte, error) {
	client, err := cmgr.Get(ctx, externalSecret.Spec.SecretStoreRef, externalSecret.Namespace, remoteRef.SourceRef)
	if err != nil {
		return nil, err
	}

	// get all secrets from the store that match the selector
	callCtx, span := startProviderSpan(ctx, providerOpGetAllSecrets, externalSecret.Spec.SecretStoreRef, remoteRef.SourceRef, "")
	secretMap, err := client.GetAllSecrets(callCtx, *remoteRef.Find)
	tracing.End(span, err)
	if err != nil {
		return nil, fmt.Errorf("error getting all secrets: %w", err)
	}

	// rewrite the keys if needed
	secretMap, err = esutils.RewriteMap(remoteRef.Rewrite, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errRewrite, err)
	}
	if len(remoteRef.Rewrite) == 0 {
		secretMap, err = esutils.ConvertKeys(remoteRef.Find.ConversionStrategy, secretMap)
		if err != nil {
			return nil, fmt.Errorf(errConvert, remoteRef.Find.ConversionStrategy, err)
		}
	}

	// validate the keys
	err = esutils.ValidateKeys(r.Log, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errInvalidKeys, err)
	}

	// decode the secrets if needed
	secretMap, err = decoding.DecodeMap(remoteRef.Find.DecodingStrategy, secretMap)
	if err != nil {
		return nil, fmt.Errorf(errDecode, remoteRef.Find.DecodingStrategy, err)
	}
	if err := validateFetchedSecretMap(remoteRef.Find.NullBytePolicy, secretMap); err != nil {
		return nil, err
	}
	if genState != nil {
		genState.EnqueueFlagLatestStateForGC(generatorStateKey(i))
	}
	return secretMap, nil
}

func validateFetchedSecretValue(policy esv1.ExternalSecretNullBytePolicy, key string, value []byte) error {
	if policy != esv1.ExternalSecretNullBytePolicyFail || !bytes.Contains(value, []byte{0}) {
		return nil
	}

	return fmt.Errorf(`fetched secret value for key %q contains null bytes; use a text-safe format such as PEM/base64 or leave nullBytePolicy unset for intentional binary data`, key)
}

func validateFetchedSecretMap(policy esv1.ExternalSecretNullBytePolicy, secretMap map[string][]byte) error {
	if policy != esv1.ExternalSecretNullBytePolicyFail {
		return nil
	}

	keys := make([]string, 0, len(secretMap))
	for key := range secretMap {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	for _, key := range keys {
		if err := validateFetchedSecretValue(policy, key, secretMap[key]); err != nil {
			return err
		}
	}

	return nil
}

func shouldSkipGenerator(r *Reconciler, generatorDef *apiextensions.JSON) (bool, error) {
	var genControllerClass genv1alpha1.ControllerClassResource
	err := json.Unmarshal(generatorDef.Raw, &genControllerClass)
	if err != nil {
		return false, err
	}
	var controllerClass = genControllerClass.Spec.ControllerClass
	return controllerClass != "" && controllerClass != r.ControllerClass, nil
}
