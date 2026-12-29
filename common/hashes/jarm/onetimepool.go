package jarm

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"go.uber.org/multierr"
)

// oneTimePool is a pool designed to create continuous bare connections that are for one time only usage
type oneTimePool struct {
	address         string
	idleConnections chan net.Conn
	InFlightConns   *inFlightConns
	ctx             context.Context
	cancel          context.CancelFunc
	FastDialer      *fastdialer.Dialer
	// maxConns stops Run after this many connections were opened, so the pool
	// does not dial ahead of the probes; 0 means no limit
	maxConns int
	// beforeRedial runs before a connection is dialed again after a failed
	// attempt, so the caller can take a slot for that redial
	beforeRedial func(context.Context) error
	// dialFn dials the pool address; overridable in tests
	dialFn func(ctx context.Context) (net.Conn, error)
}

func newOneTimePool(ctx context.Context, address string, poolSize int) (*oneTimePool, error) {
	idleConnections := make(chan net.Conn, poolSize)
	inFlightConns, err := newInFlightConns()
	if err != nil {
		return nil, err
	}
	pool := &oneTimePool{
		address:         address,
		idleConnections: idleConnections,
		InFlightConns:   inFlightConns,
	}
	pool.dialFn = pool.dial
	if ctx != nil {
		pool.ctx = ctx
	}
	pool.ctx, pool.cancel = context.WithCancel(ctx)
	return pool, nil
}

// dialRetryDelay is how long Run waits before redialing a failed target
const dialRetryDelay = 100 * time.Millisecond

// dial connects to the pool address through the fast dialer when one is set
func (p *oneTimePool) dial(ctx context.Context) (net.Conn, error) {
	if p.FastDialer != nil {
		return p.FastDialer.Dial(ctx, "tcp", p.address)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", p.address)
}

// Acquire acquires an idle connection from the pool
func (p *oneTimePool) Acquire(c context.Context) (net.Conn, error) {
	select {
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	case <-c.Done():
		return nil, c.Err()
	case conn := <-p.idleConnections:
		p.InFlightConns.Remove(conn)
		return conn, nil
	}
}

func (p *oneTimePool) Run() error {
	opened := 0
	for {
		conn, err := p.dialFn(p.ctx)
		if err != nil {
			// a target that refuses connections fails instantly; wait
			// between attempts or the loop spins at full cpu
			select {
			case <-p.ctx.Done():
				return p.ctx.Err()
			case <-time.After(dialRetryDelay):
			}
			if p.ctx.Err() != nil {
				return p.ctx.Err()
			}
			// a redial after a failure is another connection attempt, so it
			// takes its own slot before it goes out
			if p.beforeRedial != nil {
				if err := p.beforeRedial(p.ctx); err != nil {
					return err
				}
			}
			if p.ctx.Err() != nil {
				return p.ctx.Err()
			}
			continue
		}
		p.InFlightConns.Add(conn)
		select {
		case <-p.ctx.Done():
			p.InFlightConns.Remove(conn)
			_ = conn.Close()
			return p.ctx.Err()
		case p.idleConnections <- conn:
		}
		opened++
		if p.maxConns > 0 && opened >= p.maxConns {
			return nil
		}
	}
}

func (p *oneTimePool) Close() error {
	p.cancel()
	return p.InFlightConns.Close()
}

type inFlightConns struct {
	sync.Mutex
	inflightConns map[net.Conn]struct{}
}

func newInFlightConns() (*inFlightConns, error) {
	return &inFlightConns{inflightConns: make(map[net.Conn]struct{})}, nil
}

func (i *inFlightConns) Add(conn net.Conn) {
	i.Lock()
	defer i.Unlock()

	i.inflightConns[conn] = struct{}{}
}

func (i *inFlightConns) Remove(conn net.Conn) {
	i.Lock()
	defer i.Unlock()

	delete(i.inflightConns, conn)
}

func (i *inFlightConns) Close() error {
	i.Lock()
	defer i.Unlock()

	var errs []error
	for conn := range i.inflightConns {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
		delete(i.inflightConns, conn)
	}
	return multierr.Combine(errs...)
}
