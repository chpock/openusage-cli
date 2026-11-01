use super::{Error, Result};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{net::TcpStream, time::timeout};

pub(super) const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Client {
    stream: TcpStream,
    channel: u16,
    epoch: u32,
    corr: u64,
}

impl Client {
    pub(super) async fn connect(paths: &[PathBuf]) -> Result<Self> {
        let info = paths
            .iter()
            // The SDK opens synchronously; a FIFO would block outside async deadlines.
            .filter(|path| std::fs::metadata(path).is_ok_and(|meta| meta.is_file()))
            .find_map(|path| connection_file::read_for_client(path).ok())
            .ok_or(Error::Local("no usable Claustrum connection file"))?;
        let mut connected = None;
        for endpoint in &info.endpoints {
            // The protocol is a local authenticated bus, never a remote credential export.
            let address = endpoint
                .host
                .parse::<std::net::IpAddr>()
                .map_err(|_| Error::Local("Claustrum endpoint must be a loopback IP address"))?;
            if !address.is_loopback() || endpoint.port == 0 {
                return Err(Error::Local(
                    "Claustrum endpoint must be a loopback IP address",
                ));
            }
            if let Ok(Ok(stream)) = timeout(
                Duration::from_secs(2),
                TcpStream::connect((address, endpoint.port)),
            )
            .await
            {
                connected = Some(stream);
                break;
            }
        }
        let mut stream = connected.ok_or(Error::Local("cannot connect to Claustrum"))?;
        authenticate_client(&mut stream, &info, Duration::from_secs(2))
            .await
            .map_err(|_| Error::Local("Claustrum transport authentication failed"))?;
        let mut client = Self {
            stream,
            channel: 0,
            epoch: 0,
            corr: 0,
        };
        let value = client
            .exchange(json!({
                "op":"route.open",
                "target": RouteTarget::ManagementSurface { module_id: "claustrum".to_owned() },
                "identity": BindIdentity::new("openusage-cli", "claustrum"),
            }))
            .await?;
        client.channel = value
            .get("route_channel")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0)
            .ok_or(Error::Protocol)?;
        client.epoch = value
            .get("route_epoch")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n != 0)
            .ok_or(Error::Protocol)?;
        Ok(client)
    }

    pub(super) async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let value = self
            .exchange(json!({ "method":method, "params":params }))
            .await?;
        super::unwrap_result(value)
    }

    async fn exchange(&mut self, body: Value) -> Result<Value> {
        self.corr += 1;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            self.channel,
            self.epoch,
            self.corr,
            serde_json::to_vec(&body).map_err(|_| Error::Protocol)?,
        )
        .map_err(|_| Error::Protocol)?;
        timeout(RPC_TIMEOUT, async {
            write_frame(&mut self.stream, &frame)
                .await
                .map_err(|_| Error::Local("Claustrum transport write failed"))?;
            loop {
                let reply = read_frame(&mut self.stream)
                    .await
                    .map_err(|_| Error::Protocol)?
                    .ok_or(Error::Local("Claustrum disconnected"))?;
                if reply.header.corr != self.corr
                    || reply.header.channel != self.channel
                    || reply.header.epoch != self.epoch
                {
                    continue;
                }
                match reply.header.ty {
                    FrameType::Response => {
                        return serde_json::from_slice(&reply.body).map_err(|_| Error::Protocol);
                    }
                    FrameType::Error => return Err(Error::Local("Claustrum route or RPC refused")),
                    _ => continue,
                }
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

pub(super) fn run<T>(future: impl std::future::Future<Output = Result<T>>) -> anyhow::Result<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Local("cannot initialize Claustrum client runtime"))?;
    runtime
        .block_on(async { timeout(OPERATION_TIMEOUT, future).await })
        .map_err(|_| Error::Timeout)?
        .map_err(Into::into)
}
