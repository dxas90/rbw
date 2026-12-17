use futures_util::StreamExt as _;

#[derive(Debug, Hash, Eq, PartialEq, Copy, Clone)]
enum Streams {
    Requests,
    Timer,
}

#[derive(Debug)]
enum Action {
    Set(std::time::Duration, u64),
    Clear,
}

pub struct Timeout {
    req_w: tokio::sync::mpsc::UnboundedSender<Action>,
    // Bumped by every `set` and `clear`. The timer sends the generation it
    // was set in, so a firing that was already queued when the timeout was
    // re-armed or cleared can be recognised as stale (`is_current`).
    generation: std::sync::atomic::AtomicU64,
    // When the running timer fires, so a re-exec can hand the rest of it
    // to the new agent (`remaining`).
    deadline: std::sync::Mutex<Option<std::time::Instant>>,
}

impl Timeout {
    // The receiver yields the generation of each firing timer.
    pub fn new() -> (Self, tokio::sync::mpsc::UnboundedReceiver<u64>) {
        let (req_w, req_r) = tokio::sync::mpsc::unbounded_channel();
        let (timer_w, timer_r) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            enum Event {
                Request(Action),
                Timer(u64),
            }
            let mut stream = tokio_stream::StreamMap::new();
            stream.insert(
                Streams::Requests,
                tokio_stream::wrappers::UnboundedReceiverStream::new(req_r)
                    .map(Event::Request)
                    .boxed(),
            );
            while let Some(event) = stream.next().await {
                match event {
                    (_, Event::Request(Action::Set(dur, generation))) => {
                        stream.insert(
                            Streams::Timer,
                            futures_util::stream::once(async move {
                                // Poll SystemTime so the timer keeps counting
                                // down even when the system is asleep or
                                // hibernating (tokio::time::sleep and
                                // Instant::elapsed both pause during sleep).
                                let start = std::time::SystemTime::now();
                                loop {
                                    match start.elapsed() {
                                        Ok(elapsed) if elapsed >= dur => break,
                                        Ok(_) => {
                                            tokio::time::sleep(
                                                std::time::Duration::from_secs(
                                                    1,
                                                ),
                                            )
                                            .await;
                                        }
                                        // Clock went backwards — expire the
                                        // timer immediately to stay safe.
                                        Err(e) => {
                                            eprintln!(
                                                "Backwards time jump by \
                                                 {:.2}s detected, \
                                                 immediately expire timer.",
                                                e.duration().as_secs_f32()
                                            );
                                            break;
                                        }
                                    }
                                }
                            })
                            .map(move |()| Event::Timer(generation))
                            .boxed(),
                        );
                    }
                    (_, Event::Request(Action::Clear)) => {
                        stream.remove(&Streams::Timer);
                    }
                    (_, Event::Timer(generation)) => {
                        timer_w.send(generation).unwrap();
                    }
                }
            }
        });
        (
            Self {
                req_w,
                generation: std::sync::atomic::AtomicU64::new(0),
                deadline: std::sync::Mutex::new(None),
            },
            timer_r,
        )
    }

    pub fn set(&self, dur: std::time::Duration) {
        *self.deadline.lock().unwrap() =
            std::time::Instant::now().checked_add(dur);
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        self.req_w.send(Action::Set(dur, generation)).unwrap();
    }

    // Whether a firing of generation `generation` is still the latest
    // state, i.e. the timeout was neither re-armed nor cleared since.
    pub fn is_current(&self, generation: u64) -> bool {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
            == generation
    }

    pub fn clear(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.deadline.lock().unwrap() = None;
        self.req_w.send(Action::Clear).unwrap();
    }

    // The time left until the timer fires, or `None` when none is running.
    pub fn remaining(&self) -> Option<std::time::Duration> {
        self.deadline.lock().unwrap().map(|deadline| {
            deadline.saturating_duration_since(std::time::Instant::now())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn firing_queued_before_a_new_set_is_stale() {
        let (timeout, mut timer) = Timeout::new();
        timeout.set(std::time::Duration::from_millis(1));
        // The timer polls every 1s (SystemTime-based to survive sleep), so
        // wait longer than that before setting the second timer.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        timeout.set(std::time::Duration::from_secs(3600));
        let fired = timer.recv().await.unwrap();
        assert!(!timeout.is_current(fired));
    }

    #[tokio::test]
    async fn latest_firing_is_current_until_cleared() {
        let (timeout, mut timer) = Timeout::new();
        timeout.set(std::time::Duration::from_millis(1));
        let fired = timer.recv().await.unwrap();
        assert!(timeout.is_current(fired));
        timeout.clear();
        assert!(!timeout.is_current(fired));
    }
}
