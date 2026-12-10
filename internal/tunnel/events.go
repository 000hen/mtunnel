package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"sync"

	"mtunnel-libp2p/internal/carrier"

	"github.com/libp2p/go-libp2p/core/peer"
)

type Action string

const (
	TOKEN      Action = "TOKEN"
	DISCONNECT Action = "DISCONNECT"
	CONNECTED  Action = "CONNECTED"
	LIST       Action = "LIST"
	ERROR      Action = "ERROR"
	SHUTDOWN   Action = "SHUTDOWN"
)

type Input struct {
	Action    Action  `json:"action"`
	SessionId peer.ID `json:"session_id"`
}

type Output struct {
	Action    Action     `json:"action"`
	SessionId peer.ID    `json:"session_id,omitempty"`
	Sessions  []peer.ID  `json:"sessions,omitempty"`
	Token     string     `json:"token,omitempty"`
	Addr      string     `json:"addr,omitempty"`
	Port      int        `json:"port,omitempty"`
	Error     string     `json:"error,omitempty"`
	Tier      carrier.ID `json:"tier,omitempty"`
}

type Emitter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewEmitter(w io.Writer) *Emitter {
	return &Emitter{w: w}
}

// Emit logs rather than returns errors: the control channel is advisory.
func (e *Emitter) Emit(out Output) {
	data, err := json.Marshal(out)
	if err != nil {
		log.Printf("Error marshaling output action: %v", err)
		return
	}
	data = append(data, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.w.Write(data); err != nil {
		log.Printf("Error writing output action: %v", err)
	}
}

// A nil sessions (client mode) ignores LIST and DISCONNECT.
func handleControl(ctx context.Context, in io.Reader, e *Emitter, sessions *SessionManager, requestShutdown func(reason string)) {
	decoder := json.NewDecoder(in)
	// Buffered so the reader goroutine can exit after this function returns.
	inputs := make(chan Input, 1)
	errs := make(chan error, 1)
	go func() {
		for {
			var input Input
			if err := decoder.Decode(&input); err != nil {
				errs <- err
				return
			}
			inputs <- input
		}
	}()

	for {
		select {
		case <-ctx.Done():
			log.Println("IO handler shutting down...")
			return

		case err := <-errs:
			if errors.Is(err, io.EOF) {
				log.Println("Input stream closed, stopping IO action handler")
				return
			}
			log.Printf("Error decoding input action, stopping IO action handler: %v", err)
			return

		case input := <-inputs:
			switch input.Action {
			case LIST:
				if sessions == nil {
					log.Println("LIST action ignored: session management not available in this mode")
					continue
				}
				e.Emit(Output{Action: LIST, Sessions: sessions.List()})

			case DISCONNECT:
				if sessions == nil {
					log.Println("DISCONNECT action ignored: session management not available in this mode")
					continue
				}
				// Remove emits the DISCONNECT event itself.
				sessions.Remove(input.SessionId)
				log.Printf("Disconnect requested for session %s", input.SessionId)

			case SHUTDOWN:
				log.Println("Shutdown action received from stdin")
				if requestShutdown != nil {
					requestShutdown("shutdown action from stdin")
				}
				return

			default:
				log.Printf("Unknown action received: %s", input.Action)
			}
		}
	}
}
