//! Asking a network about a name it holds: the one wait a DNS query and a dial share.

use std::io;
use std::sync::Arc;

use super::{HeldName, PublishedView, TailnetSlot, ViewPermit};
use crate::tunnel::{DNS_TIMEOUT, ExchangeErr, Tunnel};

/// Why a name the network held got no answer from it.
pub(crate) enum NameErr {
    Refused,
    Withdrawn,
    Io(io::Error),
}

impl From<io::Error> for NameErr {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl TailnetSlot {
    /// Judges the name again at every later view, so one withdrawn meanwhile is not waited
    /// for. `waited` is set when a view held the name back before settling it.
    pub(crate) async fn ask_name<T, F>(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
        waited: &mut bool,
        ask: impl Fn(Arc<Tunnel>, Arc<PublishedView>, ViewPermit) -> F,
    ) -> Result<T, NameErr>
    where
        F: Future<Output = Result<T, ExchangeErr>>,
    {
        loop {
            let view = self.view();
            match view.judge_name(host).held().ok_or(NameErr::Withdrawn)? {
                HeldName::Refuse => return Err(NameErr::Refused),
                HeldName::Wait(rev) => {
                    *waited = true;
                    self.wait_view_after(rev, deadline).await?;
                }
                HeldName::Answer(permit) => match self.ready_tunnel(permit)? {
                    Some(tunnel) => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
                        }
                        match ask(tunnel, view, permit).await {
                            Ok(answer) => return Ok(answer),
                            Err(ExchangeErr::StaleRev) => {
                                self.wait_view_after(permit.rev, deadline).await?;
                            }
                            Err(ExchangeErr::Io(err)) => return Err(err.into()),
                        }
                    }
                    None => self
                        .wait_view_after(permit.rev, deadline)
                        .await
                        .map_err(|err| match err.kind() {
                            io::ErrorKind::TimedOut => self.not_running(),
                            _ => err,
                        })?,
                },
            }
        }
    }

    pub(crate) async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
        self.ask_name(host, deadline, &mut false, |tunnel, _, permit| async move {
            tunnel.exchange_admitted(permit.rev, query).await
        })
        .await
        .map_err(|err| match err {
            NameErr::Refused => self.refuse_error("tailnet name is currently unavailable"),
            NameErr::Withdrawn => io::Error::new(
                io::ErrorKind::NotConnected,
                "tailnet no longer claims this name",
            ),
            NameErr::Io(err) => err,
        })
    }
}
