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

package ctrlcommon

import (
	"container/list"
	"context"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// DefaultSecretReadCacheMaxEntries is the default LRU capacity for the targeted Secret read cache.
	DefaultSecretReadCacheMaxEntries = 2048

	// maxCachedSecretBytes caps the size of an individual cached Secret to keep memory bounded.
	maxCachedSecretBytes = 256 * 1024

	// maxCachedTotalBytes caps the total cached Secret payload across all LRU entries.
	maxCachedTotalBytes = 32 * 1024 * 1024
)

type secretCacheEntry struct {
	key    client.ObjectKey
	uid    types.UID
	rv     string
	size   int
	secret *corev1.Secret
}

type secretReadCacheClient struct {
	client.Client
	metadataReader client.Reader
	maxEntries     int
	maxTotalBytes  int

	mu         sync.Mutex
	lru        *list.List
	entries    map[client.ObjectKey]*list.Element
	totalBytes int
}

// NewSecretReadCacheClient wraps base with a bounded LRU cache for *corev1.Secret reads
// validated against PartialObjectMetadata (UID + ResourceVersion) read from base.
//
// When base disables caching for *corev1.Secret via controller-runtime Client CacheOptions.DisableFor,
// pass the manager's cache.Cache explicitly via NewSecretReadCacheClientWithMetadataReader so
// PartialObjectMetadata lookups hit the metadata informer instead of bypassing the cache.
func NewSecretReadCacheClient(base client.Client, maxEntries int) client.Client {
	return NewSecretReadCacheClientWithMetadataReader(base, base, maxEntries)
}

// NewSecretReadCacheClientWithMetadataReader wraps base with a bounded LRU cache for *corev1.Secret reads,
// using metadataReader to look up PartialObjectMetadata (UID + ResourceVersion) before serving cached values.
// If metadataReader is nil, base is used.
func NewSecretReadCacheClientWithMetadataReader(base client.Client, metadataReader client.Reader, maxEntries int) client.Client {
	if base == nil {
		return nil
	}
	if metadataReader == nil {
		metadataReader = base
	}
	if maxEntries <= 0 {
		maxEntries = DefaultSecretReadCacheMaxEntries
	}
	return &secretReadCacheClient{
		Client:         base,
		metadataReader: metadataReader,
		maxEntries:     maxEntries,
		maxTotalBytes:  maxCachedTotalBytes,
		lru:            list.New(),
		entries:        make(map[client.ObjectKey]*list.Element),
	}
}

func (c *secretReadCacheClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if len(opts) > 0 {
		return c.Client.Get(ctx, key, obj, opts...)
	}
	sec, ok := obj.(*corev1.Secret)
	if !ok {
		return c.Client.Get(ctx, key, obj, opts...)
	}

	meta := &metav1.PartialObjectMetadata{}
	meta.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	if metaErr := c.metadataReader.Get(ctx, key, meta); metaErr == nil && meta.UID != "" && meta.ResourceVersion != "" {
		if cached := c.get(key, meta.UID, meta.ResourceVersion); cached != nil {
			cached.DeepCopyInto(sec)
			return nil
		}
	}

	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		c.evict(key)
		return err
	}

	if sec.UID != "" && sec.ResourceVersion != "" {
		if size := secretApproxBytes(sec); size <= maxCachedSecretBytes {
			c.put(key, sec.DeepCopy(), size)
			return nil
		}
	}
	c.evict(key)
	return nil
}

func (c *secretReadCacheClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	c.evictIfSecret(obj)
	return c.Client.Update(ctx, obj, opts...)
}

func (c *secretReadCacheClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	c.evictIfSecret(obj)
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *secretReadCacheClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	c.evictIfSecret(obj)
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *secretReadCacheClient) evictIfSecret(obj client.Object) {
	if _, ok := obj.(*corev1.Secret); ok {
		c.evict(client.ObjectKeyFromObject(obj))
	}
}

func (c *secretReadCacheClient) get(key client.ObjectKey, uid types.UID, rv string) *corev1.Secret {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		return nil
	}
	entry := elem.Value.(*secretCacheEntry)
	if entry.uid != uid || entry.rv != rv {
		return nil
	}
	c.lru.MoveToFront(elem)
	return entry.secret
}

func (c *secretReadCacheClient) put(key client.ObjectKey, secret *corev1.Secret, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[key]; ok {
		entry := elem.Value.(*secretCacheEntry)
		c.totalBytes -= entry.size
		entry.uid = secret.UID
		entry.rv = secret.ResourceVersion
		entry.size = size
		entry.secret = secret
		c.totalBytes += size
		c.lru.MoveToFront(elem)
	} else {
		entry := &secretCacheEntry{
			key:    key,
			uid:    secret.UID,
			rv:     secret.ResourceVersion,
			size:   size,
			secret: secret,
		}
		elem := c.lru.PushFront(entry)
		c.entries[key] = elem
		c.totalBytes += size
	}

	for c.lru.Len() > c.maxEntries || (c.maxTotalBytes > 0 && c.totalBytes > c.maxTotalBytes) {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*secretCacheEntry)
		c.totalBytes -= evicted.size
		delete(c.entries, evicted.key)
		c.lru.Remove(back)
	}
}

func (c *secretReadCacheClient) evict(key client.ObjectKey) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[key]; ok {
		evicted := elem.Value.(*secretCacheEntry)
		c.totalBytes -= evicted.size
		delete(c.entries, key)
		c.lru.Remove(elem)
	}
}

func secretApproxBytes(sec *corev1.Secret) int {
	total := 0
	for k, v := range sec.Data {
		total += len(k) + len(v)
	}
	for k, v := range sec.StringData {
		total += len(k) + len(v)
	}
	for k, v := range sec.Annotations {
		total += len(k) + len(v)
	}
	for k, v := range sec.Labels {
		total += len(k) + len(v)
	}
	return total
}
