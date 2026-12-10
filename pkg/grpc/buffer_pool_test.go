package grpc_test

import (
	"fmt"
	"testing"

	_ "github.com/buildbarn/bb-storage/pkg/grpc"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc/mem"
)

func TestDefaultBufferPoolIntermediateTiers(t *testing.T) {
	pool := mem.DefaultBufferPool()

	for exp := 15; exp < 20; exp++ {
		requestSize := 1<<exp + 1
		t.Run(fmt.Sprintf("requestSize=%d", requestSize), func(t *testing.T) {
			buf := pool.Get(requestSize)
			defer pool.Put(buf)
			require.Len(t, *buf, requestSize)
			require.LessOrEqual(t, cap(*buf), 2*requestSize)
		})
	}
}

func TestDefaultBufferPoolDoesNotPoolOversizedBuffers(t *testing.T) {
	pool := mem.DefaultBufferPool()
	oversized := 2<<20 + 16<<10
	buf := pool.Get(oversized)
	require.Len(t, *buf, oversized)
	require.Equal(t, oversized, cap(*buf))
	// Returning an oversized buffer must be a safe no-op.
	pool.Put(buf)
}
