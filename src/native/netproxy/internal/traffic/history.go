package traffic

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/logfile"
	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/paths"
	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/provider"
)

const (
	historyBatchLimit  = 32
	historyByteLimit   = 64 << 20
	historyRecordLimit = 2 << 20
	historyCountLimit  = 8192
	MaxHistoryPage     = 100
)

type Batch struct {
	ID        string     `json:"id"`
	StartedAt time.Time  `json:"started_at"`
	StoppedAt *time.Time `json:"stopped_at,omitempty"`
	Running   bool       `json:"running"`
	Count     int        `json:"count"`
	Size      int64      `json:"size"`
	Name      string     `json:"name,omitempty"`
	Imported  bool       `json:"imported,omitempty"`
}

type savedRecord struct {
	name         string
	id           string
	host         string
	size         int64
	sequence     uint64
	mediaSize    int64
	responseType int
}

type savedBatch struct {
	Batch
	records   []savedRecord
	sequence  uint64
	mediaSize int64
}

type historyStore struct {
	mu         sync.Mutex
	layout     paths.Layout
	batches    []*savedBatch
	byteLimit  int64
	mediaLimit int64
	staged     int64
	mediaSlots chan struct{}
}

type pendingRecord struct {
	record            Record
	request, response *mediaSpool
}

type historyWriter struct {
	queue   chan pendingRecord
	done    chan struct{}
	dropped atomic.Bool
}

func openHistory(layout paths.Layout) *historyStore {
	h := &historyStore{layout: layout, byteLimit: historyByteLimit, mediaLimit: mediaBudget, mediaSlots: make(chan struct{}, 8)}
	dirs, err := os.ReadDir(layout.TrafficHistory())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.warn()
	}
	for _, dir := range dirs {
		if !dir.IsDir() || !ValidRecordID(dir.Name()) {
			continue
		}
		batch := &savedBatch{}
		if !readHistoryJSON(h.path(dir.Name(), "batch.json"), 4096, &batch.Batch) ||
			batch.ID != dir.Name() || batch.StartedAt.IsZero() {
			continue
		}
		batch.Running = false
		batch.Count, batch.Size = 0, 0
		lastRecord := batch.StartedAt
		files, _ := os.ReadDir(h.path(batch.ID))
		blobs := make(map[string]bool)
		for _, file := range files {
			if strings.HasPrefix(file.Name(), ".netproxy-") && strings.HasSuffix(file.Name(), ".tmp") {
				_ = os.Remove(h.path(batch.ID, file.Name()))
				continue
			}
			var seq uint64
			var id string
			if file.Type().IsRegular() {
				seq, id = historyRecordName(file.Name())
			}
			if id == "" {
				continue
			}
			info, err := file.Info()
			if err != nil || info.Size() == 0 || info.Size() > historyRecordLimit {
				continue
			}
			saved := savedRecord{name: file.Name(), id: id, size: info.Size(), sequence: seq}
			record, ok := h.readRecord(batch, saved)
			if !ok {
				_ = os.Remove(h.path(batch.ID, file.Name()))
				continue
			}
			saved.host = historyHost(record.Host)
			saved.responseType = responseBodyType(record)
			for _, side := range []string{"request", "response"} {
				if body := bodyFor(record, side); body != nil && body.Blob {
					blobs[mediaName(id, side)] = true
					saved.mediaSize += int64(body.CapturedSize)
				}
			}
			batch.mediaSize += saved.mediaSize
			batch.sequence = max(batch.sequence, seq)
			batch.records = append(batch.records, saved)
			batch.Size += info.Size() + saved.mediaSize
			if info.ModTime().After(lastRecord) {
				lastRecord = info.ModTime()
			}
		}
		for _, file := range files {
			if strings.HasSuffix(file.Name(), ".blob") && !blobs[file.Name()] {
				_ = os.Remove(h.path(batch.ID, file.Name()))
			}
		}
		if batch.StoppedAt == nil {
			batch.StoppedAt = &lastRecord
		}
		batch.Count = len(batch.records)
		h.batches = append(h.batches, batch)
	}
	slices.SortFunc(h.batches, func(a, b *savedBatch) int { return a.StartedAt.Compare(b.StartedAt) })
	if err := h.prune(nil, 0, 0); err != nil {
		h.warn()
	}
	if err := h.pruneMedia(nil, 0); err != nil {
		h.warn()
	}
	return h
}

func historyRecordName(name string) (uint64, string) {
	if len(name) != 16+1+26+5 || name[16] != '-' || !strings.HasSuffix(name, ".json") || !ValidRecordID(name[17:43]) {
		return 0, ""
	}
	var seq uint64
	if n, err := fmt.Sscanf(name[:16], "%x", &seq); n != 1 || err != nil {
		return 0, ""
	}
	return seq, name[17:43]
}

func readHistoryJSON(path string, limit int64, value any) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	return err == nil && int64(len(data)) <= limit && json.Unmarshal(data, value) == nil
}

func (h *historyStore) path(parts ...string) string {
	return filepath.Join(append([]string{h.layout.TrafficHistory()}, parts...)...)
}

func (h *historyStore) warn() {
	_ = logfile.AppendEntry(h.layout.ServiceLog(), logfile.Entry{
		Level: "WARN", Component: "traffic", Event: "traffic.history", Result: "failed",
		ErrorCode: "traffic.history_incomplete", Message: "部分抓包记录未保存到本地",
	})
}

func (h *historyStore) saveBatch(batch *savedBatch) error {
	metadata := batch.Batch
	metadata.Count, metadata.Size, metadata.Running = 0, 0, false
	data, err := json.Marshal(metadata, json.Deterministic(true))
	if err != nil {
		return err
	}
	return provider.WriteAtomic(h.path(batch.ID, "batch.json"), data, 0o600)
}

func (h *historyStore) start(batch *savedBatch) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.batches = append(h.batches, batch)
	if h.saveBatch(batch) != nil || h.prune(batch, 0, 0) != nil {
		h.warn()
	}
}

func (h *historyStore) finish(batch *savedBatch) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	batch.Running, batch.StoppedAt = false, &now
	if h.saveBatch(batch) != nil {
		h.warn()
	}
}

func (h *historyStore) writer(batch *savedBatch) *historyWriter {
	w := &historyWriter{queue: make(chan pendingRecord, 16), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		warned := false
		for record := range w.queue {
			if failed := h.appendPending(batch, record) != nil; !warned && (failed || w.dropped.Load()) {
				h.warn()
				warned = true
			}
		}
		if !warned && w.dropped.Load() {
			h.warn()
		}
	}()
	return w
}

func (w *historyWriter) stop() {
	close(w.queue)
	<-w.done
}

func (h *historyStore) append(batch *savedBatch, record Record) error {
	return h.appendPending(batch, pendingRecord{record: record})
}

func (h *historyStore) appendPending(batch *savedBatch, pending pendingRecord) error {
	record := pending.record
	spools := [...]*mediaSpool{pending.request, pending.response}
	for _, spool := range spools {
		if spool != nil {
			<-spool.done
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var mediaSize int64
	var moved []string
	committed := false
	defer func() {
		for _, spool := range spools {
			if spool != nil {
				spool.release()
			}
		}
		if !committed {
			for _, path := range moved {
				_ = os.Remove(path)
			}
		}
	}()
	if record.hasMedia {
		detail := *record.HTTP
		record.HTTP = &detail
	}
	for i, side := range []string{"request", "response"} {
		spool := spools[i]
		if spool == nil || spool.size == 0 {
			continue
		}
		path := h.path(batch.ID, mediaName(record.ID, side))
		if err := os.Rename(spool.path, path); err != nil {
			continue
		}
		moved = append(moved, path)
		body := bodyFor(record, side)
		body.Blob, body.CapturedSize = true, int(spool.size)
		body.Truncated = body.incomplete || spool.size < body.Size
		mediaSize += spool.size
	}
	data, err := json.Marshal(record, json.Deterministic(true))
	if err != nil {
		return err
	}
	size := int64(len(data))
	if size > historyRecordLimit || size > h.byteLimit {
		return errors.New("capture record exceeds history limit")
	}
	if err := h.prune(batch, size, 1); err != nil {
		return err
	}
	if err := h.pruneMedia(batch, size); err != nil {
		return err
	}
	for batch.Count >= historyCountLimit || batch.Size-batch.mediaSize+size > h.byteLimit {
		if err := h.removeOldestRecord(batch); err != nil {
			return err
		}
	}
	if _, err := os.Stat(h.path(batch.ID, "batch.json")); errors.Is(err, os.ErrNotExist) {
		if err := h.saveBatch(batch); err != nil {
			return err
		}
	}
	batch.sequence++
	name := fmt.Sprintf("%016x-%s.json", batch.sequence, record.ID)
	if err := provider.WriteAtomic(h.path(batch.ID, name), data, 0o600); err != nil {
		return err
	}
	batch.records = append(batch.records, savedRecord{name, record.ID, historyHost(record.Host), size, batch.sequence, mediaSize, responseBodyType(record)})
	batch.Count++
	batch.Size += size + mediaSize
	batch.mediaSize += mediaSize
	committed = true
	return nil
}

func (h *historyStore) removeOldestRecord(batch *savedBatch) error {
	first := batch.records[0]
	if err := os.Remove(h.path(batch.ID, first.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if first.mediaSize != 0 {
		for _, side := range []string{"request", "response"} {
			_ = os.Remove(h.path(batch.ID, mediaName(first.id, side)))
		}
	}
	batch.records = batch.records[1:]
	batch.Count--
	batch.Size -= first.size + first.mediaSize
	batch.mediaSize -= first.mediaSize
	return nil
}

func (h *historyStore) prune(active *savedBatch, incoming int64, count int) error {
	total := incoming
	for _, batch := range h.batches {
		total += batch.Size - batch.mediaSize
		count += batch.Count
	}
	for i := 0; i < len(h.batches) && (len(h.batches) > historyBatchLimit || total > h.byteLimit || count > historyCountLimit); {
		batch := h.batches[i]
		if batch == active || batch.Running {
			i++
			continue
		}
		if err := os.RemoveAll(h.path(batch.ID)); err != nil {
			return err
		}
		total -= batch.Size - batch.mediaSize
		count -= batch.Count
		h.batches = slices.Delete(h.batches, i, i+1)
	}
	return nil
}

func (h *historyStore) list() []Batch {
	h.mu.Lock()
	defer h.mu.Unlock()
	result := make([]Batch, 0, len(h.batches))
	for i := len(h.batches) - 1; i >= 0; i-- {
		result = append(result, h.batches[i].Batch)
	}
	return result
}

func (h *historyStore) entries(id string) ([]Entry, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []Entry{}
	for i := len(h.batches) - 1; i >= 0; i-- {
		batch := h.batches[i]
		if id != "" && batch.ID != id {
			continue
		}
		for i := len(batch.records) - 1; i >= 0 && len(out) < maxEntries; i-- {
			file := batch.records[i]
			if entry, ok := h.readEntry(batch, file); ok {
				out = append(out, entry)
			}
		}
		return out, true
	}
	return out, id == ""
}

func (h *historyStore) readRecord(batch *savedBatch, file savedRecord) (Record, bool) {
	var record Record
	ok := readHistoryJSON(h.path(batch.ID, file.name), historyRecordLimit, &record)
	if ok && record.ID == file.id {
		for _, side := range []string{"request", "response"} {
			if body := bodyFor(record, side); body != nil && body.Blob {
				info, err := os.Lstat(h.path(batch.ID, mediaName(record.ID, side)))
				if err != nil || !info.Mode().IsRegular() || info.Size() != int64(body.CapturedSize) || info.Size() <= 0 || info.Size() > MaxMediaBody {
					body.Blob, body.CapturedSize, body.Truncated = false, 0, true
				}
			}
		}
	}
	return record, ok && record.ID == file.id
}

func (h *historyStore) readEntry(batch *savedBatch, file savedRecord) (Entry, bool) {
	var entry Entry
	ok := readHistoryJSON(h.path(batch.ID, file.name), historyRecordLimit, &entry)
	return entry, ok && entry.ID == file.id
}

func (h *historyStore) record(id string) (Record, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, batch := range h.batches {
		for _, file := range batch.records {
			if file.id == id {
				return h.readRecord(batch, file)
			}
		}
	}
	return Record{}, false
}

type HistoryPage struct {
	Batch   string  `json:"batch,omitempty"`
	Entries []Entry `json:"entries"`
	Before  string  `json:"before,omitempty"`
	Since   string  `json:"since,omitempty"`
	Oldest  string  `json:"oldest,omitempty"`
}

type PageRequest struct {
	Batch         string
	Host          string
	Query         string
	Before, Since uint64
	Incremental   bool
	Limit         int
	ResponseTypes ResponseTypes
}

func (c *Controller) HistoryPage(request PageRequest) (HistoryPage, bool) {
	page, ok, err := c.HistoryPageContext(context.Background(), request)
	return page, ok && err == nil
}

func (c *Controller) HistoryPageContext(ctx context.Context, request PageRequest) (HistoryPage, bool, error) {
	if err := ctx.Err(); err != nil {
		return HistoryPage{}, false, err
	}
	if c.history == nil {
		return HistoryPage{Entries: []Entry{}}, request.Batch == "", nil
	}
	if request.Batch == "" {
		request.Batch = c.activeHistoryBatch()
	}
	limit := min(MaxHistoryPage, max(1, request.Limit))
	request.Limit = limit
	lowerQuery := normalizeSearchQuery(request.Query)

	var liveEntries []Entry
	if request.Before == 0 {
		host := historyHost(request.Host)
		if lowerQuery == "" {
			for _, meta := range c.snapshotInFlightMeta(request.Batch) {
				if (host != "" && historyHost(meta.entry.Host) != host) || !request.ResponseTypes.matches(meta.responseType) {
					continue
				}
				liveEntries = append(liveEntries, meta.entry)
				if len(liveEntries) == limit {
					break
				}
			}
		} else {
			liveEntries = c.matchInFlightEntries(request.Batch, host, request.ResponseTypes, lowerQuery, limit)
		}
	}

	if !request.Incremental && request.Before == 0 && len(liveEntries) >= limit {
		page, ok, err := c.history.pageContext(ctx, PageRequest{
			Batch: request.Batch, Host: request.Host, Query: request.Query,
			Limit: 1, ResponseTypes: request.ResponseTypes,
		})
		if err != nil || !ok {
			return page, false, err
		}
		// 若持久化批次已有匹配项，将游标指向最新持久化序号之后，避免加载更早记录时跳过首条持久化记录。
		if latestSeq := c.history.latestSequence(page.Batch); latestSeq > 0 && len(page.Entries) > 0 {
			page.Before = strconv.FormatUint(latestSeq+1, 10)
		} else {
			page.Before = ""
		}
		page.Entries = liveEntries[:limit]
		return page, true, nil
	}

	histReq := request
	if request.Before == 0 && len(liveEntries) > 0 {
		if request.Incremental {
			if limit+len(liveEntries) > MaxHistoryPage {
				histReq.Limit = max(1, MaxHistoryPage-min(len(liveEntries), MaxHistoryPage/2))
			}
		} else {
			histReq.Limit = limit - len(liveEntries)
		}
	}
	page, ok, err := c.history.pageContext(ctx, histReq)
	if err != nil || !ok || len(liveEntries) == 0 {
		return page, ok, err
	}
	// 增量轮询必须完整返回 page.Since 覆盖的全部持久化记录，流式记录只占用剩余槽位，避免游标跳过未返回的记录。
	liveRoom := MaxHistoryPage - len(page.Entries)
	merged := make([]Entry, 0, min(MaxHistoryPage, len(liveEntries)+len(page.Entries)))
	seen := make(map[string]bool, len(page.Entries))
	for _, e := range page.Entries {
		seen[e.ID] = true
	}
	for _, e := range liveEntries {
		if !seen[e.ID] && len(merged) < liveRoom {
			merged = append(merged, e)
		}
	}
	merged = append(merged, page.Entries...)
	page.Entries = merged
	return page, true, nil
}

func (c *Controller) activeHistoryBatch() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != nil && c.batch != nil {
		return c.batch.ID
	}
	return ""
}

func (h *historyStore) latestSequence(batchID string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.batches) - 1; i >= 0; i-- {
		b := h.batches[i]
		if batchID != "" && b.ID != batchID {
			continue
		}
		if len(b.records) == 0 {
			return 0
		}
		return b.records[len(b.records)-1].sequence
	}
	return 0
}

func (h *historyStore) page(request PageRequest) (HistoryPage, bool) {
	page, ok, err := h.pageContext(context.Background(), request)
	return page, ok && err == nil
}

func (h *historyStore) pageContext(ctx context.Context, request PageRequest) (HistoryPage, bool, error) {
	if err := ctx.Err(); err != nil {
		return HistoryPage{}, false, err
	}
	h.mu.Lock()
	page := HistoryPage{Entries: []Entry{}}
	lowerQuery := normalizeSearchQuery(request.Query)
	for i := len(h.batches) - 1; i >= 0; i-- {
		batch := h.batches[i]
		if request.Batch != "" && request.Batch != batch.ID {
			continue
		}
		page.Batch = batch.ID
		if len(batch.records) == 0 {
			h.mu.Unlock()
			return page, true, nil
		}
		limit := min(MaxHistoryPage, max(1, request.Limit))
		page.Oldest = strconv.FormatUint(batch.records[0].sequence, 10)
		records := batch.records
		filtered := request.Host != "" || request.ResponseTypes != 0 || lowerQuery != ""
		if request.Host != "" || request.ResponseTypes != 0 {
			host := historyHost(request.Host)
			records = nil
			for _, record := range batch.records {
				if (host == "" || record.host == host) && request.ResponseTypes.matches(record.responseType) {
					records = append(records, record)
				}
			}
		}
		if lowerQuery != "" {
			candidates := slices.Clone(records)
			latestSeq := batch.records[len(batch.records)-1].sequence
			batchID := batch.ID
			h.mu.Unlock()
			queried, err := h.queryPage(ctx, batchID, latestSeq, page, candidates, request, limit, lowerQuery)
			if err != nil {
				return HistoryPage{}, false, err
			}
			return queried, true, nil
		}
		low, high := 0, len(records)
		if request.Incremental {
			low, _ = slices.BinarySearchFunc(records, request.Since, compareSequence)
			for low < high && records[low].sequence <= request.Since {
				low++
			}
			high = min(high, low+limit)
		} else {
			if request.Before != 0 {
				high, _ = slices.BinarySearchFunc(records, request.Before, compareSequence)
			}
			low = max(0, high-limit)
			if low > 0 {
				page.Before = strconv.FormatUint(records[low].sequence, 10)
			}
		}
		if filtered && request.Before == 0 && high == len(records) {
			page.Since = strconv.FormatUint(batch.records[len(batch.records)-1].sequence, 10)
		} else if high > 0 {
			page.Since = strconv.FormatUint(records[high-1].sequence, 10)
		}
		for i := high - 1; i >= low; i-- {
			if entry, ok := h.readEntry(batch, records[i]); ok {
				page.Entries = append(page.Entries, entry)
			}
		}
		h.mu.Unlock()
		return page, true, nil
	}
	h.mu.Unlock()
	return page, request.Batch == "", nil
}

func (h *historyStore) queryPage(
	ctx context.Context,
	batchID string,
	latestBatchSeq uint64,
	page HistoryPage,
	candidates []savedRecord,
	request PageRequest,
	limit int,
	lowerQuery string,
) (HistoryPage, error) {
	batch := &savedBatch{Batch: Batch{ID: batchID}}
	if request.Incremental {
		low, _ := slices.BinarySearchFunc(candidates, request.Since, compareSequence)
		for low < len(candidates) && candidates[low].sequence <= request.Since {
			low++
		}
		var asc []Entry
		var lastSeq uint64
		reachedEnd := true
		for i := low; i < len(candidates); i++ {
			if err := ctx.Err(); err != nil {
				return HistoryPage{}, err
			}
			rec, ok := h.readRecord(batch, candidates[i])
			if !ok {
				continue
			}
			matched, hint := recordMatchesQuery(rec, lowerQuery)
			if !matched {
				continue
			}
			entry := rec.Entry
			entry.MatchHint = hint
			asc = append(asc, entry)
			lastSeq = candidates[i].sequence
			if len(asc) == limit {
				if i+1 < len(candidates) {
					reachedEnd = false
				}
				break
			}
		}
		for i := len(asc) - 1; i >= 0; i-- {
			page.Entries = append(page.Entries, asc[i])
		}
		if reachedEnd {
			page.Since = strconv.FormatUint(latestBatchSeq, 10)
		} else if lastSeq > 0 {
			page.Since = strconv.FormatUint(lastSeq, 10)
		}
		return page, nil
	}

	high := len(candidates)
	if request.Before != 0 {
		high, _ = slices.BinarySearchFunc(candidates, request.Before, compareSequence)
	}
	var firstSeq, lastSeq uint64
	for i := high - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return HistoryPage{}, err
		}
		rec, ok := h.readRecord(batch, candidates[i])
		if !ok {
			continue
		}
		matched, hint := recordMatchesQuery(rec, lowerQuery)
		if !matched {
			continue
		}
		if len(page.Entries) == limit {
			page.Before = strconv.FormatUint(lastSeq, 10)
			break
		}
		if len(page.Entries) == 0 {
			firstSeq = candidates[i].sequence
		}
		lastSeq = candidates[i].sequence
		entry := rec.Entry
		entry.MatchHint = hint
		page.Entries = append(page.Entries, entry)
	}
	if request.Before == 0 {
		page.Since = strconv.FormatUint(latestBatchSeq, 10)
	} else if firstSeq > 0 {
		page.Since = strconv.FormatUint(firstSeq, 10)
	}
	return page, nil
}

type CaptureDomain struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

func (c *Controller) HistoryDomains(id string) ([]CaptureDomain, bool) {
	if c.history == nil {
		return []CaptureDomain{}, id == ""
	}
	if id == "" {
		id = c.activeHistoryBatch()
	}
	domains, ok := c.history.domains(id)
	if !ok {
		return domains, false
	}
	liveHosts := c.snapshotInFlightHosts(id)
	if len(liveHosts) == 0 {
		return domains, true
	}
	counts := make(map[string]int, len(domains)+len(liveHosts))
	for _, d := range domains {
		counts[d.Host] = d.Count
	}
	for _, rawHost := range liveHosts {
		if host := historyHost(rawHost); host != "" {
			counts[host]++
		}
	}
	merged := make([]CaptureDomain, 0, len(counts))
	for host, count := range counts {
		merged = append(merged, CaptureDomain{Host: host, Count: count})
	}
	slices.SortFunc(merged, func(a, b CaptureDomain) int { return strings.Compare(a.Host, b.Host) })
	return merged, true
}

func (h *historyStore) domains(id string) ([]CaptureDomain, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	domains := []CaptureDomain{}
	for i := len(h.batches) - 1; i >= 0; i-- {
		batch := h.batches[i]
		if id != "" && batch.ID != id {
			continue
		}
		counts := map[string]int{}
		for _, record := range batch.records {
			if record.host != "" {
				counts[record.host]++
			}
		}
		for host, count := range counts {
			domains = append(domains, CaptureDomain{Host: host, Count: count})
		}
		slices.SortFunc(domains, func(a, b CaptureDomain) int { return strings.Compare(a.Host, b.Host) })
		return domains, true
	}
	return domains, id == ""
}

func historyHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return canonicalHost(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
}

func compareSequence(record savedRecord, sequence uint64) int {
	switch {
	case record.sequence < sequence:
		return -1
	case record.sequence > sequence:
		return 1
	default:
		return 0
	}
}

func (h *historyStore) remove(id string, active *savedBatch) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := 0; i < len(h.batches); {
		batch := h.batches[i]
		if id != "" && batch.ID != id {
			i++
			continue
		}
		if batch == active {
			for batch.Count != 0 {
				if err := h.removeOldestRecord(batch); err != nil {
					return false, err
				}
			}
			i++
		} else {
			if err := os.RemoveAll(h.path(batch.ID)); err != nil {
				return false, err
			}
			h.batches = slices.Delete(h.batches, i, i+1)
		}
		if id != "" {
			return true, nil
		}
	}
	return id == "", nil
}
