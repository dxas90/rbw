use std::io::{BufRead as _, Write as _};

use anyhow::Context as _;

pub struct Sock {
    writer: std::os::unix::net::UnixStream,
    reader: std::io::BufReader<std::os::unix::net::UnixStream>,
}

impl Sock {
    // not returning anyhow::Result here because we want to be able to handle
    // specific kinds of std::io::Results differently
    pub fn connect() -> std::io::Result<Self> {
        let stream = std::os::unix::net::UnixStream::connect(
            rbw::dirs::socket_file(),
        )?;
        let read_half = stream.try_clone()?;
        Ok(Self {
            writer: stream,
            reader: std::io::BufReader::new(read_half),
        })
    }

    pub fn send(
        &mut self,
        msg: &rbw::protocol::Request,
    ) -> anyhow::Result<()> {
        self.writer
            .write_all(
                serde_json::to_string(msg)
                    .context("failed to serialize message to agent")?
                    .as_bytes(),
            )
            .context("failed to send message to agent")?;
        self.writer
            .write_all(b"\n")
            .context("failed to send message to agent")?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn send_login_secret(
        &mut self,
        secret: &rbw::locked::Password,
    ) -> anyhow::Result<()> {
        let bytes = secret.password();
        self.writer
            .write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
        self.writer.write_all(bytes)?;
        Ok(())
    }

    // The next response, or `None` once the agent closed the connection.
    pub fn recv_or_eof(
        &mut self,
    ) -> anyhow::Result<Option<rbw::protocol::Response>> {
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .context("failed to read message from agent")?;
        if line.is_empty() {
            return Ok(None);
        }
        Ok(Some(parse_response(&line)?))
    }

    pub fn recv(&mut self) -> anyhow::Result<rbw::protocol::Response> {
        loop {
            let mut line = String::new();
            self.reader
                .read_line(&mut line)
                .context("failed to read message from agent")?;
            let response = parse_response(&line)?;
            if let rbw::protocol::Response::Progress { message } = response {
                eprintln!("{message}");
            } else {
                return Ok(response);
            }
        }
    }
}

// An empty line means the agent closed the connection without answering
// (restarted by an upgrade, crashed, or killed); say so instead of letting
// the JSON parser report "EOF while parsing".
fn parse_response(line: &str) -> anyhow::Result<rbw::protocol::Response> {
    anyhow::ensure!(
        !line.trim().is_empty(),
        "rbw-agent closed the connection (it may have restarted or crashed)"
    );
    serde_json::from_str(line).context("failed to parse message from agent")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock_from_stream(stream: std::os::unix::net::UnixStream) -> Sock {
        let read_half = stream.try_clone().unwrap();
        Sock {
            writer: stream,
            reader: std::io::BufReader::new(read_half),
        }
    }

    #[test]
    fn a_closed_connection_is_reported_as_such() {
        for line in ["", "\n", "  "] {
            let error = parse_response(line).unwrap_err().to_string();
            assert!(error.contains("closed the connection"), "{error}");
        }
        let (client, agent) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(agent);
        let error = sock_from_stream(client).recv().unwrap_err().to_string();
        assert!(error.contains("closed the connection"), "{error}");
        assert!(parse_response("{\"type\":\"Ack\"}\n").is_ok());
        let error = format!("{:#}", parse_response("nope").unwrap_err());
        assert!(error.contains("failed to parse"), "{error}");
    }

    #[test]
    fn receives_final_response_after_buffered_progress_messages() {
        let (client, mut agent) =
            std::os::unix::net::UnixStream::pair().unwrap();
        agent.write_all(b"{\"type\":\"Progress\",\"message\":\"Touch security key\"}\n{\"type\":\"Progress\",\"message\":\"Waiting\"}\n{\"type\":\"Ack\"}\n").unwrap();
        drop(agent);
        assert!(matches!(
            sock_from_stream(client).recv().unwrap(),
            rbw::protocol::Response::Ack
        ));
    }
}
