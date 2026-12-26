package main

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Копируем заголовки
func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// Основной обработчик HTTP и HTTPS
func handleConnection(w http.ResponseWriter, r *http.Request) {
	logTrace("Incoming request", "method", r.Method, "url", r.URL, "host", r.Host)

	if r.Method == http.MethodConnect {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
			return
		}

		clientConn, _, err := hj.Hijack()
		if err != nil {
			slog.Error("Hijack error", "error", err)
			return
		}

		target := r.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}

		domain := strings.Split(r.Host, ":")[0]

		upstream, ok := findWorkingProxy(domain)
		if !ok {
			slog.Error("No working proxy found", "domain", domain)
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			clientConn.Close()
			return
		}

		slog.Info("CONNECT", "target", target, "proxy", upstream)

		upURL, err := url.Parse(upstream)
		if err != nil {
			slog.Error("Invalid upstream URL", "error", err)
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			clientConn.Close()
			return
		}

		// Dial с keepalive
		dialer := net.Dialer{
			Timeout:   time.Duration(cfg.Timeouts.ClientConnection.Timeout) * time.Millisecond,
			KeepAlive: time.Duration(cfg.Timeouts.ClientConnection.KeepAlive) * time.Millisecond,
		}

		upstreamConn, err := dialer.Dial("tcp", upURL.Host)
		if err != nil {
			slog.Error("Dial upstream error", "proxy", upstream, "target", target, "error", err)
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			clientConn.Close()
			return
		}

		// Включаем TCP keepalive
		if tcp, ok := upstreamConn.(*net.TCPConn); ok {
			tcp.SetKeepAlive(true)
			tcp.SetKeepAlivePeriod(time.Duration(cfg.Timeouts.ClientConnection.KeepAlive) * time.Millisecond)
		}
		if tcp, ok := clientConn.(*net.TCPConn); ok {
			tcp.SetKeepAlive(true)
			tcp.SetKeepAlivePeriod(time.Duration(cfg.Timeouts.ClientConnection.KeepAlive) * time.Millisecond)
		}

		// Отправляем CONNECT на upstream
		connectReq := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
		if _, err := upstreamConn.Write([]byte(connectReq)); err != nil {
			slog.Error("Upstream write error", "proxy", upstream, "target", target, "error", err)
			clientConn.Close()
			upstreamConn.Close()
			return
		}

		// Читаем ответ от upstream
		reader := bufio.NewReader(upstreamConn)
		resp, err := http.ReadResponse(reader, r)
		if err != nil {
			slog.Error("Upstream CONNECT read error", "proxy", upstream, "target", target, "error", err)
			clientConn.Close()
			upstreamConn.Close()
			return
		}
		resp.Body.Close()

		if resp.StatusCode != 200 {
			slog.Error("Upstream refused CONNECT", "proxy", upstream, "status", resp.StatusCode, "target", r.Host)
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			clientConn.Close()
			upstreamConn.Close()
			return
		}

		// Подтверждаем клиенту
		if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			upstreamConn.Close()
			clientConn.Close()
			return
		}

		logTrace("Tunnel established", "client", clientConn.RemoteAddr(), "target", target)

		// Двунаправленное копирование с корректным закрытием
		done := make(chan struct{}, 2)

		go func() {
			_, _ = io.Copy(upstreamConn, clientConn)
			if tcp, ok := upstreamConn.(*net.TCPConn); ok {
				tcp.CloseWrite()
			}
			done <- struct{}{}
		}()

		go func() {
			_, _ = io.Copy(clientConn, upstreamConn)
			if tcp, ok := clientConn.(*net.TCPConn); ok {
				tcp.CloseWrite()
			}
			done <- struct{}{}
		}()

		// Ждём завершения обеих сторон
		<-done
		<-done

		upstreamConn.Close()
		clientConn.Close()

		logTrace("Tunnel closed", "target", target)
		return
	}
	// HTTP GET/POST
	domain := r.URL.Hostname()
	upstream, ok := findWorkingProxy(domain)
	if !ok {
		http.Error(w, "No proxy available", http.StatusBadGateway)
		return
	}

	proxyURL, _ := url.Parse(upstream)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	req, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header = r.Header

	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
