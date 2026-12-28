// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"time"
)

const (
	requestTimeout  = 60 * time.Second
	recoveryTimeout = 16 * time.Minute
)

// Client invokes the fixed helper API. It cannot select an executable or send
// a command line; callers can choose only the operations exposed below.
type Client struct{ socketPath string }

func NewClient() *Client { return &Client{socketPath: DefaultPaths().Socket} }

func (c *Client) Status(ctx context.Context) (Status, error) {
	resp, err := c.call(ctx, Request{Version: protocolVersion, Operation: OpStatus})
	if err != nil {
		return Status{}, err
	}
	if resp.Status == nil {
		return Status{}, errors.New("helper returned no status")
	}
	return *resp.Status, nil
}

func (c *Client) Scan(ctx context.Context, iface string) ([]Network, error) {
	resp, err := c.call(ctx, Request{Version: protocolVersion, Operation: OpScan, Interface: iface})
	return resp.Networks, err
}

func (c *Client) Join(ctx context.Context, iface, ssid, password string) error {
	_, err := c.call(ctx, Request{
		Version: protocolVersion, Operation: OpJoin,
		Interface: iface, SSID: ssid, Password: password,
	})
	return err
}

func (c *Client) Recover(ctx context.Context, iface, ssid, wordlist, resumeFile string) (bool, bool, error) {
	resp, err := c.call(ctx, Request{Version: protocolVersion, Operation: OpRecover, Interface: iface, SSID: ssid, Wordlist: wordlist, ResumeFile: resumeFile})
	if err != nil {
		return false, false, err
	}
	return resp.Recovered, resp.Connected, nil
}

func (c *Client) SetProxy(ctx context.Context, iface string, port int) error {
	_, err := c.call(ctx, Request{
		Version: protocolVersion, Operation: OpSetProxy, Interface: iface, ProxyPort: port,
	})
	return err
}

func (c *Client) RestoreProxy(ctx context.Context, iface string) error {
	_, err := c.call(ctx, Request{Version: protocolVersion, Operation: OpRestoreProxy, Interface: iface})
	return err
}

func (c *Client) RestoreNetwork(ctx context.Context, iface string) error {
	_, err := c.call(ctx, Request{Version: protocolVersion, Operation: OpRestoreNetwork, Interface: iface})
	return err
}

func (c *Client) call(ctx context.Context, req Request) (Response, error) {
	if runtime.GOOS != "darwin" {
		return Response{}, unsupportedPlatformError()
	}
	if err := validateRequest(req); err != nil {
		return Response{}, err
	}
	if err := requireSecureSocket(c.socketPath); err != nil {
		return Response{}, err
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return Response{}, fmt.Errorf("connect to privileged helper: %w", err)
	}
	defer conn.Close()
	timeout := requestTimeout
	if req.Operation == OpRecover {
		timeout = recoveryTimeout
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return Response{}, err
	}
	payload, err := json.Marshal(req) //nolint:gosec // password rides only the root-owned local IPC socket; String redacts it.
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(payload); err != nil {
		return Response{}, fmt.Errorf("send helper request: %w", err)
	}
	writer, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		return Response{}, errors.New("helper connection cannot finish request framing")
	}
	if err := writer.CloseWrite(); err != nil {
		return Response{}, fmt.Errorf("finish helper request: %w", err)
	}
	responsePayload, err := readMessage(conn)
	if err != nil {
		return Response{}, fmt.Errorf("read helper response: %w", err)
	}
	resp, err := decodeResponse(responsePayload)
	if err != nil {
		return Response{}, err
	}
	if !resp.OK {
		if resp.Error == "" {
			return Response{}, errors.New("privileged operation failed")
		}
		return Response{}, errors.New(resp.Error)
	}
	return resp, nil
}

func readMessage(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxMessageSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxMessageSize {
		return nil, errors.New("IPC message exceeds size limit")
	}
	if len(data) == 0 {
		return nil, io.EOF
	}
	return data, nil
}
