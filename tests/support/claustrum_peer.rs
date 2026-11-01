use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use subc_protocol::{Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_server, read_frame, write_frame};

pub(crate) fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

pub(crate) struct Peer {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) connection: PathBuf,
    pub(crate) task: std::thread::JoinHandle<()>,
}

pub(crate) type PeerStep = (&'static str, Box<dyn Fn(Value) -> Value + Send>);

impl Peer {
    /// One authenticated direct connection, route, and RPC per step. The callback
    /// receives params and returns the complete {result: ...} wire envelope.
    pub(crate) fn start(steps: Vec<PeerStep>) -> Self {
        use subc_transport::connection_file::{ConnectionInfo, Endpoint, write_atomic};
        let dir = private_dir();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let info = ConnectionInfo {
            schema: 1,
            wire_version: Some(subc_protocol::PROTOCOL_VERSION),
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![42; 32],
            daemon_id: [23; 16],
            pid: std::process::id(),
            daemon_ver: "synthetic".into(),
        };
        let connection = dir.path().join("connection.json");
        write_atomic(&connection, &info).unwrap();
        let task = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    for (method, respond) in steps {
                        tokio::time::timeout(Duration::from_secs(15), async {
                            let (mut stream, _) = listener.accept().await.unwrap();
                            let auth = authenticate_server(
                                &mut stream,
                                &info.key,
                                &info.daemon_id,
                                &info.daemon_ver,
                                Duration::from_secs(2),
                            )
                            .await
                            .unwrap();
                            assert_eq!(auth.role, subc_transport::DEFAULT_CLIENT_ROLE);
                            let route = read_frame(&mut stream).await.unwrap().unwrap();
                            assert_eq!((route.header.channel, route.header.epoch), (0, 0));
                            let value: Value = serde_json::from_slice(&route.body).unwrap();
                            assert_eq!(value["op"], "route.open");
                            assert_eq!(
                                value["target"],
                                serde_json::to_value(RouteTarget::ManagementSurface {
                                    module_id: "claustrum".into()
                                })
                                .unwrap()
                            );
                            assert!(value.get("consumer_identity").is_none());
                            let reply = Frame::build(
                                FrameType::Response,
                                Flags::new(false, Priority::Interactive, false),
                                0,
                                0,
                                route.header.corr,
                                serde_json::to_vec(&json!({"route_channel":9,"route_epoch":17}))
                                    .unwrap(),
                            )
                            .unwrap();
                            write_frame(&mut stream, &reply).await.unwrap();
                            let request = read_frame(&mut stream).await.unwrap().unwrap();
                            assert_eq!((request.header.channel, request.header.epoch), (9, 17));
                            let value: Value = serde_json::from_slice(&request.body).unwrap();
                            assert_eq!(value["method"], method);
                            let response = respond(value["params"].clone());
                            // A multiplexed unrelated reply must not satisfy this request.
                            let unrelated = Frame::build(
                                FrameType::Response,
                                Flags::new(false, Priority::Interactive, false),
                                9,
                                17,
                                999,
                                b"{}".to_vec(),
                            )
                            .unwrap();
                            write_frame(&mut stream, &unrelated).await.unwrap();
                            let reply = Frame::build(
                                FrameType::Response,
                                Flags::new(false, Priority::Interactive, false),
                                9,
                                17,
                                request.header.corr,
                                serde_json::to_vec(&response).unwrap(),
                            )
                            .unwrap();
                            write_frame(&mut stream, &reply).await.unwrap();
                        })
                        .await
                        .expect("synthetic Claustrum peer session timed out");
                    }
                });
        });
        Self {
            dir,
            connection,
            task,
        }
    }

    /// Synthetic TS-format enrollment file with token `a` repeated 64 times.
    pub(crate) fn token(&self) -> PathBuf {
        let token = self.dir.path().join("token.json");
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&token)
            .unwrap();
        file.write_all(
            &serde_json::to_vec(&json!({"token":"a".repeat(64),"token_generation":1})).unwrap(),
        )
        .unwrap();
        token
    }
}
