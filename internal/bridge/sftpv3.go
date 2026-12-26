package bridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	MaxDirEntriesPerPoll = 25000
	MaxSFTPPacketBytes   = 260 * 1024
	ReadChunkSize        = 32 * 1024
	TCPDialTimeout       = 15 * time.Second
	SSHHandshakeTimeout  = 15 * time.Second
	SFTPInitTimeout      = 5 * time.Second
	ReaddirBudget        = 10 * time.Second
	FileTransferTimeout  = 45 * time.Second
	StallGracePeriod     = 5 * time.Second
	MinTransferBytesPerS = 4 * 1024
	CloseTimeout         = 3 * time.Second

	// SFTP v3 packet types (draft-ietf-secsh-filexfer-02)
	fxpInit    = 1
	fxpVersion = 2
	fxpOpen    = 3
	fxpClose   = 4
	fxpRead    = 5
	fxpFstat   = 8
	fxpOpendir = 11
	fxpReaddir = 12
	fxpRemove  = 13
	fxpStatus  = 101
	fxpHandle  = 102
	fxpData    = 103
	fxpName    = 104
	fxpAttrs   = 105

	fxReadFlag      = 0x00000001
	fxEOF           = 1
	fxAttrSize      = 0x00000001
	fxAttrUIDGID    = 0x00000002
	fxAttrPerms     = 0x00000004
	fxAttrACModTime = 0x00000008
	fxAttrExtended  = 0x80000000
	sIfmtMask       = 0o170000
	sIfreg          = 0o100000
)

var (
	errAlreadyWatermarked = errors.New("already watermarked")
	errTooYoung           = errors.New("file younger than min_file_age")
)

type sftpAttrs struct {
	hasSize bool
	size    uint64
	hasPerm bool
	perm    uint32
	hasTime bool
	mtime   uint32
}

type candidateFile struct {
	remotePath string
	filename   string
	hasSize    bool
	sizeBytes  int64
	hasTime    bool
	mtimeUnix  int64
}

type listResult struct {
	candidates []candidateFile
	seenPaths  map[string]struct{}
	listed     int
	skipped    int
	truncated  bool
}

// sftpSession is a bounded, zero-CGO SFTP v3 wire client that avoids pkg/sftp's
// unbounded allocations, silent path.Base() rewriting, and blocking Close().
type sftpSession struct {
	sshClient *ssh.Client
	conn      net.Conn
	rw        io.ReadWriteCloser
	nextReqID uint32
}

func (s *sftpSession) allocID() uint32 {
	id := s.nextReqID
	s.nextReqID++
	return id
}

func (s *sftpSession) setDeadline(ctx context.Context, fallback time.Duration) {
	if s == nil || s.conn == nil {
		return
	}
	var dl time.Time
	if fallback > 0 {
		dl = time.Now().Add(fallback)
	}
	if ctxDl, ok := ctx.Deadline(); ok {
		if dl.IsZero() || ctxDl.Before(dl) {
			dl = ctxDl
		}
	}
	_ = s.conn.SetDeadline(dl)
}

func (s *sftpSession) Close() error {
	if s == nil {
		return nil
	}
	if s.conn != nil {
		_ = s.conn.SetDeadline(time.Now().Add(CloseTimeout))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if s.rw != nil {
			_ = s.rw.Close()
		}
		if s.sshClient != nil {
			_ = s.sshClient.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(CloseTimeout):
	}
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

func (s *sftpSession) writePacket(payload []byte) error {
	if len(payload) > MaxSFTPPacketBytes {
		return ErrInvalidPacket
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := s.rw.Write(hdr[:]); err != nil {
		return err
	}
	_, err := s.rw.Write(payload)
	return err
}

func (s *sftpSession) readPacket() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(s.rw, hdr[:]); err != nil {
		return 0, nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:])
	if pktLen == 0 || pktLen > MaxSFTPPacketBytes {
		return 0, nil, ErrInvalidPacket
	}
	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(io.LimitReader(s.rw, int64(pktLen)), buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func (s *sftpSession) initSFTP(ctx context.Context) error {
	s.setDeadline(ctx, SFTPInitTimeout)
	defer s.setDeadline(ctx, 0)

	var pkt [5]byte
	pkt[0] = fxpInit
	binary.BigEndian.PutUint32(pkt[1:5], 3)
	if err := s.writePacket(pkt[:]); err != nil {
		return err
	}
	typ, body, err := s.readPacket()
	if err != nil {
		return err
	}
	if typ != fxpVersion || len(body) < 4 {
		return ErrInvalidPacket
	}
	return nil
}

func parseAttrs(b []byte) (sftpAttrs, []byte, error) {
	if len(b) < 4 {
		return sftpAttrs{}, nil, ErrInvalidPacket
	}
	flags := binary.BigEndian.Uint32(b[:4])
	rest := b[4:]
	var out sftpAttrs
	if flags&fxAttrSize != 0 {
		if len(rest) < 8 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		out.hasSize = true
		out.size = binary.BigEndian.Uint64(rest[:8])
		rest = rest[8:]
	}
	if flags&fxAttrUIDGID != 0 {
		if len(rest) < 8 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		rest = rest[8:]
	}
	if flags&fxAttrPerms != 0 {
		if len(rest) < 4 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		out.hasPerm = true
		out.perm = binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
	}
	if flags&fxAttrACModTime != 0 {
		if len(rest) < 8 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		out.hasTime = true
		out.mtime = binary.BigEndian.Uint32(rest[4:8])
		rest = rest[8:]
	}
	if flags&fxAttrExtended != 0 {
		if len(rest) < 4 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		cnt := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if cnt > 64 {
			return sftpAttrs{}, nil, ErrInvalidPacket
		}
		for i := uint32(0); i < cnt; i++ {
			var err error
			if _, rest, err = readStr(rest); err != nil {
				return sftpAttrs{}, nil, err
			}
			if _, rest, err = readStr(rest); err != nil {
				return sftpAttrs{}, nil, err
			}
		}
	}
	return out, rest, nil
}

func readStr(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, ErrInvalidPacket
	}
	n := binary.BigEndian.Uint32(b[:4])
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return "", nil, ErrInvalidPacket
	}
	return string(b[:n]), b[n:], nil
}

func readBytes(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, ErrInvalidPacket
	}
	n := binary.BigEndian.Uint32(b[:4])
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, ErrInvalidPacket
	}
	return b[:n], b[n:], nil
}

func appendStr(dst []byte, s string) []byte {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
	dst = append(dst, lb[:]...)
	return append(dst, s...)
}

func appendBytes(dst, b []byte) []byte {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	dst = append(dst, lb[:]...)
	return append(dst, b...)
}

func parseStatusError(body []byte) (uint32, error) {
	if len(body) < 8 {
		return 0, ErrInvalidPacket
	}
	code := binary.BigEndian.Uint32(body[4:8])
	return code, fmt.Errorf("sftp status %d", code)
}

func (s *sftpSession) openDir(dir string) ([]byte, error) {
	reqID := s.allocID()
	pkt := make([]byte, 0, 1+4+4+len(dir))
	pkt = append(pkt, fxpOpendir)
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], reqID)
	pkt = append(pkt, idBuf[:]...)
	pkt = appendStr(pkt, dir)
	if err := s.writePacket(pkt); err != nil {
		return nil, err
	}
	typ, body, err := s.readPacket()
	if err != nil {
		return nil, err
	}
	if len(body) < 4 || binary.BigEndian.Uint32(body[:4]) != reqID {
		return nil, ErrInvalidPacket
	}
	if typ == fxpStatus {
		_, serr := parseStatusError(body)
		return nil, serr
	}
	if typ != fxpHandle {
		return nil, ErrInvalidPacket
	}
	handle, _, err := readBytes(body[4:])
	return handle, err
}

func (s *sftpSession) fstatHandle(handle []byte) (sftpAttrs, error) {
	reqID := s.allocID()
	pkt := make([]byte, 0, 1+4+4+len(handle))
	pkt = append(pkt, fxpFstat)
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], reqID)
	pkt = append(pkt, idBuf[:]...)
	pkt = appendBytes(pkt, handle)
	if err := s.writePacket(pkt); err != nil {
		return sftpAttrs{}, err
	}
	typ, body, err := s.readPacket()
	if err != nil {
		return sftpAttrs{}, err
	}
	if len(body) < 4 || binary.BigEndian.Uint32(body[:4]) != reqID {
		return sftpAttrs{}, ErrInvalidPacket
	}
	if typ == fxpStatus {
		_, serr := parseStatusError(body)
		return sftpAttrs{}, serr
	}
	if typ != fxpAttrs {
		return sftpAttrs{}, ErrInvalidPacket
	}
	attrs, _, err := parseAttrs(body[4:])
	return attrs, err
}

func (s *sftpSession) closeHandle(handle []byte) {
	if len(handle) == 0 {
		return
	}
	reqID := s.allocID()
	pkt := make([]byte, 0, 1+4+4+len(handle))
	pkt = append(pkt, fxpClose)
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], reqID)
	pkt = append(pkt, idBuf[:]...)
	pkt = appendBytes(pkt, handle)
	_ = s.writePacket(pkt)
	_, _, _ = s.readPacket()
}

func (s *sftpSession) streamListCandidates(
	ctx context.Context,
	cfg Config,
	now time.Time,
	wm *WatermarkStore,
) (listResult, error) {
	listCtx, cancel := context.WithTimeout(ctx, ReaddirBudget)
	defer cancel()
	s.setDeadline(listCtx, ReaddirBudget)
	defer s.setDeadline(ctx, 0)

	handle, err := s.openDir(cfg.RemoteDir)
	if err != nil {
		return listResult{}, err
	}
	defer s.closeHandle(handle)

	res := listResult{
		seenPaths: make(map[string]struct{}),
	}
	nowUnix := now.UTC().Unix()
	minAgeSec := int64(cfg.MinFileAge / time.Second)

	for res.listed < MaxDirEntriesPerPoll {
		if err := listCtx.Err(); err != nil {
			res.truncated = true
			return res, err
		}
		reqID := s.allocID()
		pkt := make([]byte, 0, 1+4+4+len(handle))
		pkt = append(pkt, fxpReaddir)
		var idBuf [4]byte
		binary.BigEndian.PutUint32(idBuf[:], reqID)
		pkt = append(pkt, idBuf[:]...)
		pkt = appendBytes(pkt, handle)
		if err := s.writePacket(pkt); err != nil {
			return res, err
		}

		typ, body, err := s.readPacket()
		if err != nil {
			return res, err
		}
		if len(body) < 4 || binary.BigEndian.Uint32(body[:4]) != reqID {
			return res, ErrInvalidPacket
		}
		if typ == fxpStatus {
			code, serr := parseStatusError(body)
			if code == fxEOF {
				break
			}
			return res, serr
		}
		if typ != fxpName || len(body) < 8 {
			return res, ErrInvalidPacket
		}
		count := binary.BigEndian.Uint32(body[4:8])
		rest := body[8:]
		if count > 10000 {
			return res, ErrInvalidPacket
		}
		for i := uint32(0); i < count; i++ {
			if res.listed >= MaxDirEntriesPerPoll {
				res.truncated = true
				break
			}
			// Preserve raw wire filename (never run path.Base before validation).
			filename, r1, err := readStr(rest)
			if err != nil {
				return res, err
			}
			longname, r2, err := readStr(r1)
			if err != nil {
				return res, err
			}
			attrs, r3, err := parseAttrs(r2)
			if err != nil {
				return res, err
			}
			rest = r3
			res.listed++

			if err := SanitizeSingleSegmentFilename(filename); err != nil {
				res.skipped++
				continue
			}
			if attrs.hasPerm {
				if (attrs.perm & sIfmtMask) != sIfreg {
					res.skipped++
					continue
				}
			} else if len(longname) > 0 && longname[0] != '-' {
				res.skipped++
				continue
			}
			if IsTempFilename(filename) {
				res.skipped++
				continue
			}
			matched, merr := path.Match(cfg.FileGlob, filename)
			if merr != nil || !matched {
				res.skipped++
				continue
			}
			mtime := int64(attrs.mtime)
			if minAgeSec > 0 && attrs.hasTime && nowUnix-mtime < minAgeSec {
				res.skipped++
				continue
			}
			if attrs.hasSize && attrs.size > uint64(cfg.MaxFileBytes) {
				res.skipped++
				continue
			}

			fullPath := path.Join(cfg.RemoteDir, filename)
			if !strings.HasPrefix(fullPath, "/") {
				fullPath = "/" + fullPath
			}
			res.seenPaths[fullPath] = struct{}{}

			// Match watermark only when READDIR reported both size (>0) and mtime;
			// entries omitting either are verified via SSH_FXP_FSTAT after Open.
			if attrs.hasSize && attrs.hasTime && attrs.size > 0 && wm.Matches(fullPath, int64(attrs.size), mtime) {
				res.skipped++
				continue
			}
			// Keep all valid candidates up to MaxDirEntriesPerPoll so sorting and FSTAT
			// watermark filtering happen BEFORE MaxFilesPerPoll caps transferred files.
			res.candidates = append(res.candidates, candidateFile{
				remotePath: fullPath,
				filename:   filename,
				hasSize:    attrs.hasSize,
				sizeBytes:  int64(attrs.size),
				hasTime:    attrs.hasTime,
				mtimeUnix:  mtime,
			})
		}
		if res.listed >= MaxDirEntriesPerPoll {
			res.truncated = true
			break
		}
	}
	sort.Slice(res.candidates, func(i, j int) bool {
		return res.candidates[i].filename < res.candidates[j].filename
	})
	return res, nil
}

// readFileBounded opens remotePath, runs pre-read and post-read SSH_FXP_FSTAT checks
// to block symlink/FIFO swaps and mid-transfer mutation, checks watermarks against the
// authoritative FSTAT size/mtime, and enforces maxBytes and a rolling stall watchdog.
func (s *sftpSession) readFileBounded(
	ctx context.Context,
	cand candidateFile,
	maxBytes int64,
	minAgeSec int64,
	nowUnix int64,
	wm *WatermarkStore,
) ([]byte, int64, bool, error) {
	xferCtx, cancel := context.WithTimeout(ctx, FileTransferTimeout)
	defer cancel()
	s.setDeadline(xferCtx, FileTransferTimeout)
	defer s.setDeadline(ctx, 0)

	reqID := s.allocID()
	pkt := make([]byte, 0, 1+4+4+len(cand.remotePath)+8)
	pkt = append(pkt, fxpOpen)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], reqID)
	pkt = append(pkt, u32[:]...)
	pkt = appendStr(pkt, cand.remotePath)
	binary.BigEndian.PutUint32(u32[:], fxReadFlag)
	pkt = append(pkt, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], 0)
	pkt = append(pkt, u32[:]...)
	if err := s.writePacket(pkt); err != nil {
		return nil, 0, false, err
	}
	typ, body, err := s.readPacket()
	if err != nil {
		return nil, 0, false, err
	}
	if len(body) < 4 || binary.BigEndian.Uint32(body[:4]) != reqID {
		return nil, 0, false, ErrInvalidPacket
	}
	if typ == fxpStatus {
		_, serr := parseStatusError(body)
		return nil, 0, false, serr
	}
	if typ != fxpHandle {
		return nil, 0, false, ErrInvalidPacket
	}
	handle, _, err := readBytes(body[4:])
	if err != nil {
		return nil, 0, false, err
	}
	defer s.closeHandle(handle)

	// Pre-read FSTAT: verify regular file mode, size limit, and authoritative watermark match.
	pre, err := s.fstatHandle(handle)
	if err != nil {
		return nil, 0, false, err
	}
	if pre.hasPerm && (pre.perm&sIfmtMask) != sIfreg {
		return nil, 0, false, ErrNonRegularFile
	}
	if pre.hasSize && pre.size > uint64(maxBytes) {
		return nil, 0, false, ErrFileTooLarge
	}
	mtimeUnix := cand.mtimeUnix
	if pre.hasTime {
		mtimeUnix = int64(pre.mtime)
	}
	if minAgeSec > 0 && pre.hasTime && nowUnix > 0 && nowUnix-mtimeUnix < minAgeSec {
		return nil, mtimeUnix, true, errTooYoung
	}
	if pre.hasSize && pre.hasTime && wm.Matches(cand.remotePath, int64(pre.size), mtimeUnix) {
		return nil, mtimeUnix, true, errAlreadyWatermarked
	}

	var data []byte
	if pre.hasSize && pre.size > 0 && pre.size <= uint64(maxBytes) && pre.size <= 1<<20 {
		data = make([]byte, 0, int(pre.size))
	}
	winStart := time.Now()
	var winStartOffset int64
	var offset int64
	for {
		if err := xferCtx.Err(); err != nil {
			return nil, 0, false, err
		}
		if elapsed := time.Since(winStart); elapsed >= StallGracePeriod {
			ms := elapsed.Milliseconds()
			if ms > 0 && ((offset-winStartOffset)*1000)/ms < MinTransferBytesPerS {
				return nil, 0, false, ErrTransferStalled
			}
			winStart = time.Now()
			winStartOffset = offset
		}
		readDL := time.Now().Add(StallGracePeriod + time.Second)
		if dl, ok := xferCtx.Deadline(); ok && dl.Before(readDL) {
			readDL = dl
		}
		if s.conn != nil {
			_ = s.conn.SetDeadline(readDL)
		}

		readReqID := s.allocID()
		rp := make([]byte, 0, 1+4+4+len(handle)+12)
		rp = append(rp, fxpRead)
		binary.BigEndian.PutUint32(u32[:], readReqID)
		rp = append(rp, u32[:]...)
		rp = appendBytes(rp, handle)
		var u64 [8]byte
		binary.BigEndian.PutUint64(u64[:], uint64(offset))
		rp = append(rp, u64[:]...)
		binary.BigEndian.PutUint32(u32[:], ReadChunkSize)
		rp = append(rp, u32[:]...)
		if err := s.writePacket(rp); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(winStart) >= StallGracePeriod {
				return nil, 0, false, ErrTransferStalled
			}
			return nil, 0, false, err
		}

		rtyp, rbody, err := s.readPacket()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(winStart) >= StallGracePeriod {
				return nil, 0, false, ErrTransferStalled
			}
			return nil, 0, false, err
		}
		if len(rbody) < 4 || binary.BigEndian.Uint32(rbody[:4]) != readReqID {
			return nil, 0, false, ErrInvalidPacket
		}
		if rtyp == fxpStatus {
			code, serr := parseStatusError(rbody)
			if code == fxEOF {
				break
			}
			return nil, 0, false, serr
		}
		if rtyp != fxpData {
			return nil, 0, false, ErrInvalidPacket
		}
		chunk, _, err := readBytes(rbody[4:])
		if err != nil {
			return nil, 0, false, err
		}
		if len(chunk) == 0 {
			break
		}
		if offset+int64(len(chunk)) > maxBytes {
			return nil, 0, false, ErrFileTooLarge
		}
		data = append(data, chunk...)
		offset += int64(len(chunk))
	}

	// Restore overall transfer deadline for post-read FSTAT.
	s.setDeadline(xferCtx, FileTransferTimeout)

	// Post-read FSTAT TOCTOU verification on the still-open handle.
	post, err := s.fstatHandle(handle)
	if err != nil {
		return nil, 0, false, err
	}
	if post.hasPerm && (post.perm&sIfmtMask) != sIfreg {
		return nil, 0, false, ErrNonRegularFile
	}
	if post.hasSize && int64(post.size) != offset {
		return nil, 0, false, ErrFileMutated
	}
	if pre.hasSize && post.hasSize && pre.size != post.size {
		return nil, 0, false, ErrFileMutated
	}
	if pre.hasTime && post.hasTime && pre.mtime != post.mtime {
		return nil, 0, false, ErrFileMutated
	}
	if post.hasTime {
		mtimeUnix = int64(post.mtime)
	}
	return data, mtimeUnix, false, nil
}

func (s *sftpSession) remove(ctx context.Context, remotePath string) error {
	rmCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.setDeadline(rmCtx, 10*time.Second)
	defer s.setDeadline(ctx, 0)

	reqID := s.allocID()
	pkt := make([]byte, 0, 1+4+4+len(remotePath))
	pkt = append(pkt, fxpRemove)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], reqID)
	pkt = append(pkt, u32[:]...)
	pkt = appendStr(pkt, remotePath)
	if err := s.writePacket(pkt); err != nil {
		return err
	}
	typ, body, err := s.readPacket()
	if err != nil {
		return err
	}
	if len(body) < 4 || binary.BigEndian.Uint32(body[:4]) != reqID {
		return ErrInvalidPacket
	}
	if typ != fxpStatus {
		return ErrInvalidPacket
	}
	code, serr := parseStatusError(body)
	if code == 0 {
		return nil
	}
	return serr
}
