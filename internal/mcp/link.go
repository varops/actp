package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/varops/actp/internal/bridge"
	"github.com/varops/actp/internal/jsonrpc"
)

// link is one ACP connection to a remote agent: the bridge runs in-process,
// and we talk ACP to it over pipes, as `actp <agent>@<server> -p` does.
type link struct {
	toBridge *io.PipeWriter
	out      *jsonrpc.Writer

	onNotify  func(*jsonrpc.Message) // in order, on the reader goroutine
	onRequest func(*jsonrpc.Message) // each on its own goroutine; answer with reply

	mu      sync.Mutex
	nextID  int
	waiting map[string]chan *jsonrpc.Message

	done    chan struct{} // closed when the bridge has stopped
	err     error         // why, once done is closed
	closing sync.Once
}

// errLinkClosed is returned for calls on a link that has stopped.
var errLinkClosed = errors.New("the connection to the agent closed")

func openLink(opts bridge.Options, onNotify, onRequest func(*jsonrpc.Message)) *link {
	toBridgeR, toBridge := io.Pipe()
	fromBridge, fromBridgeW := io.Pipe()
	l := &link{
		toBridge: toBridge, out: jsonrpc.NewWriter(toBridge),
		onNotify: onNotify, onRequest: onRequest,
		waiting: map[string]chan *jsonrpc.Message{}, done: make(chan struct{}),
	}
	bridgeDone := make(chan error, 1)
	go func() {
		err := bridge.Run(context.Background(), opts, toBridgeR, fromBridgeW)
		fromBridgeW.Close()
		toBridgeR.Close()
		bridgeDone <- err
	}()
	go func() {
		in := jsonrpc.NewReader(fromBridge)
		for {
			m, raw, err := in.Read()
			if err != nil {
				if m == nil && raw != nil {
					continue // not JSON-RPC: skip the line
				}
				break
			}
			switch m.Kind() {
			case jsonrpc.KindResponse:
				l.mu.Lock()
				ch := l.waiting[m.IDKey()]
				delete(l.waiting, m.IDKey())
				l.mu.Unlock()
				if ch != nil {
					ch <- m
				}
			case jsonrpc.KindRequest:
				go l.onRequest(m)
			case jsonrpc.KindNotification:
				l.onNotify(m)
			}
		}
		err := <-bridgeDone
		if err == nil {
			err = errLinkClosed
		}
		l.mu.Lock()
		l.err = err
		for id, ch := range l.waiting {
			close(ch)
			delete(l.waiting, id)
		}
		l.mu.Unlock()
		close(l.done)
	}()
	return l
}

// call sends a request and waits for its answer.
func (l *link) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	l.mu.Lock()
	if l.err != nil {
		err := l.err
		l.mu.Unlock()
		return nil, err
	}
	l.nextID++
	id := json.RawMessage(fmt.Sprint(l.nextID))
	ch := make(chan *jsonrpc.Message, 1)
	l.waiting[string(id)] = ch
	l.mu.Unlock()
	m, err := jsonrpc.NewRequest(id, method, params)
	if err == nil {
		err = l.out.Write(m)
	}
	if err != nil {
		l.forget(id)
		return nil, err
	}
	select {
	case r, ok := <-ch:
		if !ok {
			return nil, l.closedErr()
		}
		if r.Error != nil {
			return nil, r.Error
		}
		return r.Result, nil
	case <-ctx.Done():
		l.forget(id)
		return nil, ctx.Err()
	}
}

func (l *link) forget(id json.RawMessage) {
	l.mu.Lock()
	delete(l.waiting, string(id))
	l.mu.Unlock()
}

func (l *link) closedErr() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	return errLinkClosed
}

func (l *link) notify(method string, params any) error {
	m, err := jsonrpc.NewNotification(method, params)
	if err != nil {
		return err
	}
	return l.out.Write(m)
}

func (l *link) reply(m *jsonrpc.Message) { _ = l.out.Write(m) }

// close ends the link: the bridge says goodbye to the server, which then
// follows its on_client_exit rule for a running turn.
func (l *link) close() {
	l.closing.Do(func() { l.toBridge.Close() })
}

func (l *link) closed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}
