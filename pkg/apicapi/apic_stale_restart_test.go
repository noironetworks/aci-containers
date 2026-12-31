package apicapi

import (
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	tu "github.com/noironetworks/aci-containers/pkg/testutil"
)

// countingHandler wraps another handler and counts how many times it is
// invoked, so a test can detect an unexpected second connection attempt to
// the same fake APIC. It also atomically captures the resulting websocket
// connection from a wrapped *socketHandler, so callers do not need to read
// socketHandler.socketConn directly from another goroutine (that field is
// not synchronized against the HTTP server goroutine that sets it).
type countingHandler struct {
	inner http.Handler
	count int32
	conn  atomic.Pointer[websocket.Conn]
}

func (h *countingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt32(&h.count, 1)
	h.inner.ServeHTTP(w, r)
	if sh, ok := h.inner.(*socketHandler); ok && sh.socketConn != nil {
		h.conn.Store(sh.socketConn)
	}
}

// blockThenDropHandler blocks the first request it receives until release
// is closed, then abruptly drops the TCP connection with no response, to
// simulate a management-path black hole that eventually surfaces as a
// client-side transport error rather than an immediate failure.
type blockThenDropHandler struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *blockThenDropHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.once.Do(func() { close(h.started) })
	<-h.release
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	c, _, err := hj.Hijack()
	if err != nil {
		return
	}
	c.Close()
}

func TestStaleGenerationDeleteDoesNotRestartHealthyConnection(t *testing.T) {
	serverA := newTestServer()
	defer serverA.server.Close()
	serverB := newTestServer()
	defer serverB.server.Close()

	uA, _ := url.Parse(serverA.server.URL)
	uB, _ := url.Parse(serverB.server.URL)
	apicA := fmt.Sprintf("%s:%s", uA.Hostname(), uA.Port())
	apicB := fmt.Sprintf("%s:%s", uB.Hostname(), uB.Port())

	serverA.mux.Handle("/api/aaaLogin.json", &loginSucc{})
	serverB.mux.Handle("/api/aaaLogin.json", &loginSucc{})

	connectCountA := &countingHandler{inner: serverA.sh}
	connectCountB := &countingHandler{inner: serverB.sh}
	serverA.mux.Handle("/sockettesttoken", connectCountA)
	serverB.mux.Handle("/sockettesttoken", connectCountB)

	deleteHandler := &blockThenDropHandler{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	serverA.mux.Handle("/api/mo/uni/tn-common.json", deleteHandler)

	log := logrus.New()
	log.Level = logrus.DebugLevel
	log.Formatter = &logrus.TextFormatter{DisableColors: true}

	conn, err := New(log, []string{apicA, apicB}, "admin", "noir0123", nil, nil,
		"kube", 60, 5, 60, 5, "common", nil, false)
	assert.Nil(t, err)
	conn.ReconnectInterval = 5 * time.Millisecond

	stopCh := make(chan struct{})
	defer close(stopCh)
	go conn.Run(stopCh)

	tu.WaitFor(t, "connect to A", time.Second,
		func(last bool) (bool, error) {
			return tu.WaitEqual(t, last, int32(1),
				atomic.LoadInt32(&connectCountA.count), "connect count A"), nil
		})

	deleteDone := make(chan bool, 1)
	go func() {
		deleteDone <- conn.DeleteDn("uni/tn-common")
	}()
	<-deleteHandler.started

	tu.WaitFor(t, "socket conn A established", time.Second,
		func(last bool) (bool, error) {
			return tu.WaitNotNil(t, last, connectCountA.conn.Load(),
				"socket conn"), nil
		})
	connectCountA.conn.Load().WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseGoingAway, "simulated failure"),
		time.Now().Add(time.Second))

	tu.WaitFor(t, "connect to B", time.Second,
		func(last bool) (bool, error) {
			return tu.WaitEqual(t, last, int32(1),
				atomic.LoadInt32(&connectCountB.count), "connect count B"), nil
		})

	// Let B's generation finish settling (restartCh assigned) before the
	// stale A request is released.
	time.Sleep(20 * time.Millisecond)

	close(deleteHandler.release)
	<-deleteDone

	// Give the stale failure time to reach conn.restart(), if it incorrectly
	// does.
	time.Sleep(200 * time.Millisecond)

	assert.Equal(t, int32(1), atomic.LoadInt32(&connectCountA.count),
		"a stale generation-A failure must not cause a reconnect attempt to A")
	assert.Equal(t, int32(1), atomic.LoadInt32(&connectCountB.count),
		"a stale generation-A failure must not disturb the healthy B connection")
}
