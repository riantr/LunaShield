// Resident TCP server for the NDJSON protocol.
//
// Scope: loopback-only by construction — the CLI binds 127.0.0.1 by default and
// there is no authentication. Requests are handled sequentially on one event
// loop, so the process-wide grammar/query caches are never mutated by two scans
// at once. Throughput comes from skipping cold-start work, not from serving
// many clients in parallel; use multiple daemon processes for parallelism.

///|
/// One line read from a connection. Returns `None` on EOF.
async fn read_line(conn : @socket.Tcp) -> String? {
  // The core async runtime reads BYTES and takes a byte-string pattern;
  // the standalone runtime took a String separator and returned a String.
  // The delimiter is excluded from the result in both, and `read_until`
  // returns `None` when the stream ends before the delimiter arrives.
  let bytes = conn.read_until(b"\n") catch { _ => return None }
  match bytes {
    None => None
    Some(raw) => Some(@utf8.decode(raw)) catch { _ => None }
  }
}

///|
/// Serve requests until a `shutdown` command arrives or the socket fails.
/// Each request gets exactly one response line; malformed input is answered
/// with an error response so clients never hang waiting for a reply.
pub async fn serve(addr : String) -> Unit {
  let parsed = @socket.Addr::parse(addr)
  let server = @socket.TcpServer::TcpServer(parsed, reuse_addr=true)
  let mut shutdown = false
  while !shutdown {
    let (conn, _peer) = server.accept()
    while !shutdown {
      let line = read_line(conn)
      match line {
        None => break
        Some(text) => {
          if text.trim().length() == 0 {
            continue
          }
          if @daemon.is_shutdown(text) {
            let response = @daemon.error_response("", "daemon shutting down")
            conn.write(@utf8.encode(@daemon.response_json(response) + "\n"))
            shutdown = true
          } else {
            let response = @daemon.handle_request(text)
            conn.write(@utf8.encode(@daemon.response_json(response) + "\n"))
          }
        }
      }
    }
    conn.close()
  }
  server.close()
}
