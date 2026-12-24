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

package webhook

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/external-secrets/external-secrets/runtime/esutils"
)

const (
	coalesceMaxEntries    = 4096
	coalesceMaxTotalBytes = 16 * 1024 * 1024
	coalesceMaxEntryBytes = 256 * 1024
)

var defaultWebhookCoalescer *webhookCoalescer

func init() {
	defaultWebhookCoalescer = newWebhookCoalescer(coalesceMaxEntries, coalesceMaxTotalBytes, coalesceMaxEntryBytes)
}

type coalesceKey [32]byte

type coalesceCacheEntry struct {
	key       coalesceKey
	body      []byte
	startedAt time.Time
}

type coalesceInflightCall struct {
	done      chan struct{}
	startedAt time.Time
	epoch     uint64
	body      []byte
	err       error
}

type webhookCoalescer struct {
	mu            sync.Mutex
	maxEntries    int
	maxTotalBytes int
	maxEntryBytes int
	totalBytes    int
	lru           *list.List
	entries       map[coalesceKey]*list.Element
	inflight      map[coalesceKey]*coalesceInflightCall
	active        map[coalesceKey]int
	epochs        map[coalesceKey]uint64
	hmacKey       [32]byte
	now           func() time.Time
}

func newWebhookCoalescer(maxEntries, maxTotalBytes, maxEntryBytes int) *webhookCoalescer {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic(fmt.Sprintf("webhook coalescer: failed to generate random HMAC key: %v", err))
	}
	return &webhookCoalescer{
		maxEntries:    maxEntries,
		maxTotalBytes: maxTotalBytes,
		maxEntryBytes: maxEntryBytes,
		lru:           list.New(),
		entries:       make(map[coalesceKey]*list.Element),
		inflight:      make(map[coalesceKey]*coalesceInflightCall),
		active:        make(map[coalesceKey]int),
		epochs:        make(map[coalesceKey]uint64),
		hmacKey:       key,
		now:           time.Now,
	}
}

func writeLengthPrefixedString(h hash.Hash, lenBuf *[8]byte, s string) {
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeLengthPrefixedBytes(h hash.Hash, lenBuf *[8]byte, b []byte) {
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

func (c *webhookCoalescer) computeKey(
	method string,
	reqURL string,
	headers http.Header,
	body []byte,
	w *Webhook,
	provider *Spec,
) coalesceKey {
	mac := hmac.New(sha256.New, c.hmacKey[:])
	var lenBuf [8]byte

	writeLengthPrefixedString(mac, &lenBuf, method)
	writeLengthPrefixedString(mac, &lenBuf, reqURL)

	if len(headers) > 0 {
		var stackKeys [16]string
		var keys []string
		if len(headers) <= len(stackKeys) {
			keys = stackKeys[:0]
		} else {
			keys = make([]string, 0, len(headers))
		}
		for k := range headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(keys)))
		_, _ = mac.Write(lenBuf[:])
		for _, k := range keys {
			writeLengthPrefixedString(mac, &lenBuf, k)
			vals := headers[k]
			binary.BigEndian.PutUint64(lenBuf[:], uint64(len(vals)))
			_, _ = mac.Write(lenBuf[:])
			for _, v := range vals {
				writeLengthPrefixedString(mac, &lenBuf, v)
			}
		}
	} else {
		binary.BigEndian.PutUint64(lenBuf[:], 0)
		_, _ = mac.Write(lenBuf[:])
	}

	writeLengthPrefixedBytes(mac, &lenBuf, body)
	writeLengthPrefixedString(mac, &lenBuf, w.StoreKind)

	if w.ClusterScoped {
		_, _ = mac.Write([]byte{1})
	} else {
		_, _ = mac.Write([]byte{0})
		writeLengthPrefixedString(mac, &lenBuf, w.Namespace)
	}

	if provider != nil && provider.Auth != nil && provider.Auth.NTLM != nil {
		_, _ = mac.Write([]byte{1})
	} else {
		_, _ = mac.Write([]byte{0})
	}

	switch {
	case w.hasCAHash:
		_, _ = mac.Write([]byte{1})
		_, _ = mac.Write(w.caHash[:])
	case provider != nil && len(provider.CABundle) > 0:
		sum := sha256.Sum256(provider.CABundle)
		_, _ = mac.Write([]byte{1})
		_, _ = mac.Write(sum[:])
	case provider != nil && provider.CAProvider != nil:
		_, _ = mac.Write([]byte{2})
		writeLengthPrefixedString(mac, &lenBuf, string(provider.CAProvider.Type))
		if provider.CAProvider.Namespace != nil {
			_, _ = mac.Write([]byte{1})
			writeLengthPrefixedString(mac, &lenBuf, *provider.CAProvider.Namespace)
		} else {
			_, _ = mac.Write([]byte{0})
		}
		writeLengthPrefixedString(mac, &lenBuf, provider.CAProvider.Name)
		writeLengthPrefixedString(mac, &lenBuf, provider.CAProvider.Key)
	default:
		_, _ = mac.Write([]byte{0})
	}

	var out coalesceKey
	mac.Sum(out[:0])
	return out
}

func (c *webhookCoalescer) do(
	ctx context.Context,
	key coalesceKey,
	freshness esutils.RequestFreshness,
	fetch func() ([]byte, error),
) ([]byte, time.Time, error) {
	followerStart := freshness.ReconcileStart
	if followerStart.IsZero() {
		followerStart = c.now()
	}
	notBefore := freshness.NotBefore

	for {
		c.mu.Lock()
		now := c.now()

		if elem, ok := c.entries[key]; ok {
			entry := elem.Value.(*coalesceCacheEntry)
			if !entry.startedAt.Before(notBefore) && now.Sub(entry.startedAt) <= freshness.MaxAge {
				c.lru.MoveToFront(elem)
				body := slices.Clone(entry.body)
				startedAt := entry.startedAt
				c.mu.Unlock()
				return body, startedAt, nil
			}
		}

		if call, ok := c.inflight[key]; ok && !call.startedAt.Before(notBefore) {
			c.mu.Unlock()
			select {
			case <-call.done:
				if call.err == nil {
					return slices.Clone(call.body), call.startedAt, nil
				}
				if !call.startedAt.Before(followerStart) {
					return nil, call.startedAt, call.err
				}
				// The shared call started before our reconcile began and failed.
				// Retry fresh so we do not propagate a stale pre-reconcile error.
				notBefore = followerStart
				continue
			case <-ctx.Done():
				return nil, time.Time{}, ctx.Err()
			}
		}

		// Start a new shared fetch as the leader.
		startedAt := now
		c.active[key]++
		myEpoch := c.epochs[key]
		call := &coalesceInflightCall{
			done:      make(chan struct{}),
			startedAt: startedAt,
			epoch:     myEpoch,
		}
		c.inflight[key] = call
		c.mu.Unlock()

		go func() {
			var (
				body []byte
				err  error
			)
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic during coalesced webhook request: %v", r)
				}
				c.finishInflight(key, call, body, err)
			}()
			body, err = fetch()
		}()

		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.startedAt, call.err
			}
			return slices.Clone(call.body), call.startedAt, nil
		case <-ctx.Done():
			return nil, time.Time{}, ctx.Err()
		}
	}
}

func (c *webhookCoalescer) finishInflight(key coalesceKey, call *coalesceInflightCall, body []byte, err error) {
	c.mu.Lock()
	if c.inflight[key] == call {
		delete(c.inflight, key)
	}
	if err != nil {
		c.deleteEntryLocked(key)
		if c.active[key] > 1 {
			c.epochs[key]++
		}
	} else if c.epochs[key] == call.epoch && len(body) <= c.maxEntryBytes {
		c.putLocked(key, body, call.startedAt)
	}
	c.releaseActiveLocked(key)
	call.body = body
	call.err = err
	close(call.done)
	c.mu.Unlock()
}

func (c *webhookCoalescer) beginLive(key coalesceKey) (time.Time, uint64) {
	c.mu.Lock()
	startedAt := c.now()
	c.active[key]++
	myEpoch := c.epochs[key]
	c.mu.Unlock()
	return startedAt, myEpoch
}

func (c *webhookCoalescer) finishLive(key coalesceKey, startedAt time.Time, myEpoch uint64, body []byte, err error) {
	c.mu.Lock()
	if err != nil {
		c.deleteEntryLocked(key)
		if c.active[key] > 1 {
			c.epochs[key]++
		}
	} else if c.epochs[key] == myEpoch && len(body) <= c.maxEntryBytes {
		c.putLocked(key, slices.Clone(body), startedAt)
	}
	c.releaseActiveLocked(key)
	c.mu.Unlock()
}

func (c *webhookCoalescer) releaseActiveLocked(key coalesceKey) {
	c.active[key]--
	if c.active[key] <= 0 {
		delete(c.active, key)
		delete(c.epochs, key)
	}
}

func (c *webhookCoalescer) deleteEntryLocked(key coalesceKey) {
	if elem, ok := c.entries[key]; ok {
		entry := elem.Value.(*coalesceCacheEntry)
		c.totalBytes -= len(entry.body)
		delete(c.entries, key)
		c.lru.Remove(elem)
	}
}

func (c *webhookCoalescer) putLocked(key coalesceKey, body []byte, startedAt time.Time) {
	if c.maxEntries <= 0 || c.maxTotalBytes <= 0 || len(body) > c.maxEntryBytes || len(body) > c.maxTotalBytes {
		return
	}
	if elem, ok := c.entries[key]; ok {
		entry := elem.Value.(*coalesceCacheEntry)
		if startedAt.Before(entry.startedAt) {
			return
		}
		c.totalBytes += len(body) - len(entry.body)
		entry.body = body
		entry.startedAt = startedAt
		c.lru.MoveToFront(elem)
	} else {
		elem := c.lru.PushFront(&coalesceCacheEntry{
			key:       key,
			body:      body,
			startedAt: startedAt,
		})
		c.entries[key] = elem
		c.totalBytes += len(body)
	}
	for c.lru.Len() > c.maxEntries || c.totalBytes > c.maxTotalBytes {
		back := c.lru.Back()
		if back == nil {
			break
		}
		entry := back.Value.(*coalesceCacheEntry)
		c.totalBytes -= len(entry.body)
		delete(c.entries, entry.key)
		c.lru.Remove(back)
	}
}
