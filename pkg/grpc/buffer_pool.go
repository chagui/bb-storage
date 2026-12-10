package grpc

import (
	"google.golang.org/grpc/experimental"
	"google.golang.org/grpc/mem"
)

// maxPooledBufferSizeBytes matches grpc/grpc-go#9633 (2 MiB + 8 KiB) so
// oversized buffers are not retained indefinitely in the fallback pool.
const maxPooledBufferSizeBytes = 2<<20 + 8<<10

type maxSizeBufferPool struct {
	inner   mem.BufferPool
	maxSize int
}

func (p maxSizeBufferPool) Get(length int) *[]byte {
	if length > p.maxSize {
		buf := make([]byte, length)
		return &buf
	}
	return p.inner.Get(length)
}

func (p maxSizeBufferPool) Put(buf *[]byte) {
	if cap(*buf) > p.maxSize {
		return
	}
	p.inner.Put(buf)
}

func init() {
	// Backport of grpc/grpc-go#9677 and #9633 (merged on grpc-go master, not yet
	// in v1.85.x): add 64 KiB..512 KiB tiers so ByteStream/Read chunks in that
	// range do not jump from the 32 KiB tier to 1 MiB slabs in codecV2.Marshal,
	// and avoid pooling buffers larger than 2 MiB + 8 KiB.
	//
	// Remove this override once upgraded to a grpc-go release containing #9677
	// and #9633.
	pool, err := mem.NewBinaryTieredBufferPool(8, 12, 14, 15, 16, 17, 18, 19, 20)
	if err != nil {
		panic(err)
	}
	experimental.SetDefaultBufferPool(maxSizeBufferPool{
		inner:   pool,
		maxSize: maxPooledBufferSizeBytes,
	})
}
