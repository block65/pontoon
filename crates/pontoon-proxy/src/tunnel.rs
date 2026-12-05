//! Tunnels passed through unread: for an attachment that names the hosts to
//! intercept, a CONNECT to any other host becomes a plain TCP relay to it,
//! as a non-intercepting proxy's would. Only attachments without sentinels
//! get one, since a sentinel in a tunnel the proxy cannot read could leave.

use std::sync::Arc;

use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tracing::{info, warn};

use crate::{Connection, Destination, ProxyBody, response};

/// Answer `request`'s CONNECT and relay its tunnel to `destination` unread,
/// logging the bytes each way once it closes.
pub fn pass(
    connection: Arc<Connection>,
    request: Request<Incoming>,
    destination: Destination,
) -> Response<ProxyBody> {
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let ident = Arc::clone(&connection.ident);
        let result = async {
            let mut upstream =
                tokio::net::TcpStream::connect((destination.host.as_str(), destination.port))
                    .await?;
            let mut client = TokioIo::new(upgrade.await.map_err(std::io::Error::other)?);
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await
        }
        .await;
        match result {
            Ok((sent, received)) => info!(
                attachment = ident.attachment.as_deref(),
                consumer = ident.consumer.as_deref(),
                peer = %connection.peer,
                host = destination.host.as_str(),
                port = destination.port,
                sent,
                received,
                "proxy passed tunnel"
            ),
            Err(error) => warn!(
                attachment = ident.attachment.as_deref(),
                consumer = ident.consumer.as_deref(),
                host = destination.host.as_str(),
                port = destination.port,
                error = %error,
                "passed tunnel ended with error"
            ),
        }
    });
    response(StatusCode::OK, "")
}
