import logging
import socket
import sys
import gzip
import ssl

def retrieve_url(url):
    MAX_REDIRECTS = 10
    READ_CHUNK = 4096

    def _split_url(u):
        if "://" not in u:
            return None
        scheme, rest = u.split("://", 1)
        scheme = scheme.lower().strip()
        if scheme not in ("http", "https"):
            return None
        slash = rest.find("/")
        if slash == -1:
            hostport = rest
            path = "/"
        else:
            hostport = rest[:slash]
            path = rest[slash:] if rest[slash:] else "/"
        if not hostport:
            return None
        default_port = 443 if scheme == "https" else 80
        port = default_port
        if hostport.startswith("["):
            return None
        host = hostport
        if ":" in hostport:
            h, p = hostport.rsplit(":", 1)
            if p.isdigit():
                host = h
                port = int(p)
        if not host:
            return None
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except Exception:
            return None
        return scheme, host, host_ascii, port, default_port, path

    def _percent_encode_path(path):
        safe = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
        try:
            raw = path.encode("utf-8", "strict")
        except Exception:
            return None
        out = bytearray()
        for b in raw:
            if b in safe:
                out.append(b)
            else:
                out.extend(b"%")
                hexv = "0123456789ABCDEF"
                out.append(ord(hexv[(b >> 4) & 0xF]))
                out.append(ord(hexv[b & 0xF]))
        return out.decode("ascii", "strict")

    def _recv_until(sockobj, marker):
        data = bytearray()
        while True:
            idx = data.find(marker)
            if idx != -1:
                return bytes(data[:idx + len(marker)]), bytes(data[idx + len(marker):])
            chunk = sockobj.recv(READ_CHUNK)
            if not chunk:
                return None, None
            data.extend(chunk)

    def _parse_headers(header_bytes):
        try:
            text = header_bytes.decode("iso-8859-1", "replace")
        except Exception:
            return None
        lines = text.split("\r\n")
        if not lines or not lines[0].strip():
            return None
        status_line = lines[0]
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return None
        try:
            status_code = int(parts[1])
        except Exception:
            return None
        headers = {}
        for line in lines[1:]:
            if line == "":
                break
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in headers:
                headers[k] = headers[k] + ", " + v
            else:
                headers[k] = v
        return status_code, headers, status_line

    def _read_exact(sockobj, n, initial=b""):
        buf = bytearray()
        if initial:
            buf.extend(initial)
        while len(buf) < n:
            chunk = sockobj.recv(min(READ_CHUNK, n - len(buf)))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _read_to_close(sockobj, initial=b""):
        buf = bytearray()
        if initial:
            buf.extend(initial)
        while True:
            chunk = sockobj.recv(READ_CHUNK)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def _read_chunked(sockobj, initial=b""):
        data = bytearray()
        buf = bytearray()
        if initial:
            buf.extend(initial)

        def _readline():
            nonlocal buf
            while True:
                idx = buf.find(b"\r\n")
                if idx != -1:
                    line = bytes(buf[:idx])
                    buf = buf[idx + 2:]
                    return line
                chunk = sockobj.recv(READ_CHUNK)
                if not chunk:
                    return None
                buf.extend(chunk)

        while True:
            line = _readline()
            if line is None:
                return None
            semi = line.find(b";")
            if semi != -1:
                line = line[:semi]
            line = line.strip()
            if not line:
                continue
            try:
                size = int(line.decode("ascii", "strict"), 16)
            except Exception:
                return None
            if size == 0:
                # discard trailers until CRLFCRLF
                while True:
                    idx = buf.find(b"\r\n\r\n")
                    if idx != -1:
                        buf = buf[idx + 4:]
                        return bytes(data)
                    chunk = sockobj.recv(READ_CHUNK)
                    if not chunk:
                        return bytes(data)
                    buf.extend(chunk)
            need = size + 2
            got = _read_exact(sockobj, need, initial=bytes(buf))
            if got is None:
                return None
            payload = got[:size]
            if got[size:size + 2] != b"\r\n":
                return None
            data.extend(payload)
            buf = bytearray(got[size + 2:])

    def _connect_and_get_once(u):
        parsed = _split_url(u)
        if parsed is None:
            return None
        scheme, host_unicode, host_ascii, port, default_port, path = parsed
        enc_path = _percent_encode_path(path)
        if enc_path is None:
            return None
        if port != default_port:
            host_header = "{}:{}".format(host_ascii, port)
        else:
            host_header = host_ascii
        try:
            s = socket.create_connection((host_ascii, port), timeout=10)
        except Exception as e:
            logging.debug("connect error: %r", e)
            return None
        if scheme == "https":
            try:
                ctx = ssl.create_default_context()
                s = ctx.wrap_socket(s, server_hostname=host_ascii)
            except Exception as e:
                logging.debug("ssl error: %r", e)
                try:
                    s.close()
                except Exception:
                    pass
                return None
        req_lines = [
            "GET {} HTTP/1.1".format(enc_path),
            "Host: {}".format(host_header),
            "Connection: close",
            "User-Agent: None",
            "Accept: */*",
            "",
            "",
        ]
        req = "\r\n".join(req_lines).encode("ascii", "strict")
        try:
            s.sendall(req)
        except Exception as e:
            logging.debug("send error: %r", e)
            try:
                s.close()
            except Exception:
                pass
            return None
        try:
            while True:
                header_blob, rest = _recv_until(s, b"\r\n\r\n")
                if header_blob is None:
                    try:
                        s.close()
                    except Exception:
                        pass
                    return None
                parsed_h = _parse_headers(header_blob)
                if parsed_h is None:
                    try:
                        s.close()
                    except Exception:
                        pass
                    return None
                status_code, headers, _ = parsed_h
                if status_code == 100:
                    continue
                te = headers.get("transfer-encoding", "").lower()
                if "chunked" in te:
                    body = _read_chunked(s, initial=rest)
                else:
                    cl = headers.get("content-length")
                    if cl is not None:
                        try:
                            n = int(cl.strip())
                        except Exception:
                            body = None
                        else:
                            body = _read_exact(s, n, initial=rest)
                    else:
                        body = _read_to_close(s, initial=rest)
                try:
                    s.close()
                except Exception:
                    pass
                if body is None:
                    return None
                return status_code, headers, body
        except Exception as e:
            logging.debug("recv/parse error: %r", e)
            try:
                s.close()
            except Exception:
                pass
            return None

    def _resolve_redirect(current_url, location):
        if not location:
            return None
        loc = location.strip()
        if not loc:
            return None
        if loc.startswith("//"):
            cur = _split_url(current_url)
            if cur is None:
                return None
            scheme = cur[0]
            return scheme + ":" + loc
        if loc.startswith("http://") or loc.startswith("https://"):
            return loc
        cur = _split_url(current_url)
        if cur is None:
            return None
        scheme, host_unicode, host_ascii, port, default_port, cur_path = cur
        if loc.startswith("/"):
            if port == default_port:
                return "{}://{}{}".format(scheme, host_unicode, loc)
            return "{}://{}:{}{}".format(scheme, host_unicode, port, loc)
        # Handle relative redirects
        if "/" in cur_path:
            base_dir = cur_path.rsplit("/", 1)[0]
            if base_dir == "":
                base_dir = "/"
        else:
            base_dir = "/"
        new_path = base_dir.rstrip("/") + "/" + loc
        if port == default_port:
            return "{}://{}{}".format(scheme, host_unicode, new_path)
        return "{}://{}:{}{}".format(scheme, host_unicode, port, new_path)

    def _fetch_follow_redirects(u):
        cur_url = u
        for _ in range(MAX_REDIRECTS + 1):
            got = _connect_and_get_once(cur_url)
            if got is None:
                return None
            status_code, headers, body = got
            if status_code == 200:
                # Handle gzip compression if present
                ce = headers.get("content-encoding", "").lower()
                if "gzip" in ce:
                    try:
                        body = gzip.decompress(body)
                    except Exception:
                        pass
                return body
            if 300 <= status_code <= 399:
                nxt = _resolve_redirect(cur_url, headers.get("location"))
                if nxt is None:
                    return None
                cur_url = nxt
                continue
            return None
        return None

    body1 = _fetch_follow_redirects(url)
    if body1 is None:
        return None
    body2 = _fetch_follow_redirects(url)
    if body2 is None:
        return None
    if body1 != body2:
        return None
    return body1


if __name__ == "__main__":
    try:
        result = retrieve_url(sys.argv[1])
        if result:
            sys.stdout.buffer.write(result)
        else:
            sys.exit(1)
    except Exception:
        sys.exit(1)