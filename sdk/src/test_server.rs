//! A scripted WebSocket server for the reconnect tests. Each test accepts its connections one by
//! one and plays the server side by hand.

use std::pin::pin;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::select;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Message};
use tokio_tungstenite::{WebSocketStream, accept_async};

pub(crate) type ServerSocket = WebSocketStream<TcpStream>;

/// How long a script that is still running gets after the client finished, on the test's paused
/// clock. The clock jumps to this timer as soon as the script waits on its sockets, so a script
/// that waits for a dial that does not come fails at once.
const LIMIT: Duration = Duration::from_secs(1);

/// Runs `client` while the server plays `script`, and returns the client's output. The script
/// returns its listener when it ends. A failure on one side fails the test also when it leaves
/// the other side waiting: a feed that dials again after the script ends, or a script that waits
/// for a dial that does not come.
pub(crate) async fn run<T>(
    script: impl Future<Output = TcpListener> + Send + 'static,
    client: impl Future<Output = T>,
) -> T {
    let mut script = tokio::spawn(script);
    let mut client = pin!(client);
    select! {
        output = &mut client => {
            timeout(LIMIT, script)
                .await
                .expect("the server script finishes")
                .expect("the server script passes");
            output
        }
        listener = &mut script => {
            let listener = listener.expect("the server script passes");
            select! {
                output = client => output,
                _ = listener.accept() => panic!("the client dials again after the script ends"),
            }
        }
    }
}

/// A listener on a free local port, and its `ws://` URL.
pub(crate) async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    (listener, url)
}

/// The next client connection, after the WebSocket upgrade.
pub(crate) async fn accept(listener: &TcpListener) -> ServerSocket {
    let (socket, _) = listener.accept().await.unwrap();
    accept_async(socket).await.unwrap()
}

/// The next text frame from the client, as JSON.
pub(crate) async fn receive(ws: &mut ServerSocket) -> Value {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(text) => return serde_json::from_str(&text).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

pub(crate) async fn send(ws: &mut ServerSocket, frame: Value) {
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
}

/// Sends a close frame with `code`, and does not wait for the client's reply.
pub(crate) async fn close(ws: &mut ServerSocket, code: u16) {
    ws.close(Some(CloseFrame {
        code: CloseCode::from(code),
        reason: "closing".into(),
    }))
    .await
    .unwrap();
}
