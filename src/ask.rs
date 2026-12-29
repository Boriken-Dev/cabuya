//! One question and a finished answer over a mux stream.
//!
//! ```
//! use cabuya::{ask::{ask, Answerer, Limits, Error}, mux::{LinkStream, Mux}};
//! use coqui_transport::Channel;
//!
//! fn client<C: Channel>(mux: &Mux<'_, C>) -> Result<Vec<Vec<u8>>, Error> {
//!     ask(mux, "echo/1", b"", b"hello", Limits::default())?.read_all()
//! }
//!
//! fn handler(stream: &dyn LinkStream) -> Result<(), Error> {
//!     let (question, mut answer) = Answerer::read(stream, Limits::default())?;
//!     answer.send(&question)?;
//!     answer.finish()
//! }
//! ```

use core::fmt;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use coqui_transport::{Channel, Failure};

use crate::mux::{CloseReason, LinkStream, Mux, Stream, StreamEnd, StreamLife};

/// Bounds on the bytes and time of one call.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Limits {
    /// The largest question the server will take.
    pub max_question: usize,
    /// The largest single answer message the asker will take.
    pub max_part: usize,
    /// The most bytes the asker will take across all answer messages.
    pub max_answer: usize,
    /// The asker's budget from sending the question through reading the end. The server uses this for reading the question.
    pub timeout: Duration,
    /// Not a bound: what this side sends of the call, the asker's question or the answering side's parts, is packed from this
    /// many bytes on ([`Stream::pack_from`]). `None` leaves the stream as it is. The bounds above count unpacked bytes.
    pub pack_from: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_question: 1024 * 1024,
            max_part: 1024 * 1024,
            max_answer: 4 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            pack_from: None,
        }
    }
}

/// Which bound was passed, with its configured maximum.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// Question bytes.
    Question(usize),
    /// Bytes in one answer part.
    Part(usize),
    /// Total answer bytes.
    Answer(usize),
    /// Elapsed time.
    Time(Duration),
}

/// A call that could not be completed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Refused, superseded or revoked. The peer's words are untrusted text.
    Rejected(StreamEnd),
    /// The stream ended before a complete question or answer, with its cause when available.
    CutShort(Option<StreamEnd>),
    /// A configured bound was passed. The stream has been closed.
    Limit(Limit),
    /// The stream supplied zero questions or more than one.
    BadQuestion,
    /// A channel operation failed, such as opening a stream or sending a part outside the mux's bounds.
    Channel(Failure),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(end) => write!(f, "the call was rejected ({end:?})"),
            Self::CutShort(_) => f.write_str("the call was cut short"),
            Self::Limit(Limit::Question(bytes)) => write!(f, "the question exceeded {bytes} bytes"),
            Self::Limit(Limit::Part(bytes)) => write!(f, "an answer part exceeded {bytes} bytes"),
            Self::Limit(Limit::Answer(bytes)) => write!(f, "the answer exceeded {bytes} bytes"),
            Self::Limit(Limit::Time(time)) => write!(f, "the call exceeded {time:?}"),
            Self::BadQuestion => f.write_str("expected exactly one question message"),
            Self::Channel(failure) => write!(f, "the channel failed ({failure})"),
        }
    }
}

impl std::error::Error for Error {}

fn ended(end: Option<StreamEnd>) -> Error {
    match end {
        Some(end @ (StreamEnd::Refused(_) | StreamEnd::Superseded(_) | StreamEnd::Revoked(_))) => {
            Error::Rejected(end)
        }
        _ => Error::CutShort(end),
    }
}

#[derive(Debug)]
struct Budget {
    since: Instant,
    limit: Duration,
}

impl Budget {
    fn new(limit: Duration) -> Self {
        Self {
            since: Instant::now(),
            limit,
        }
    }

    fn left(&self) -> Result<Duration, Error> {
        self.limit
            .checked_sub(self.since.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or(Error::Limit(Limit::Time(self.limit)))
    }

    fn read(&self, stream: &dyn LinkStream) -> Result<Option<Vec<u8>>, Error> {
        loop {
            let left = self.left()?.min(Duration::from_secs(u64::from(u32::MAX)));
            let received = stream.receive(Some(left));
            self.left()?;
            return match received {
                Ok(Some(part)) => Ok(Some(part)),
                Ok(None) if stream.finished_by_peer() => Ok(None),
                // A link lost after the peer's finish takes nothing from what it finished.
                Err(_)
                    if stream.finished_by_peer()
                        && matches!(stream.end(), Some(StreamEnd::LinkLost(_))) =>
                {
                    Ok(None)
                }
                // A wake, or a carrier with a shorter wait of its own: not the deadline.
                Err(Failure::Timeout) if stream.life() == StreamLife::Open => continue,
                _ => Err(ended(stream.end())),
            };
        }
    }
}

/// Opens `protocol` with `metadata`, sends the question and finishes the sending half.
/// The answer budget starts when the stream opens.
///
/// # Errors
///
/// A failed open or send, a peer rejection, or the time limit expiring while sending.
pub fn ask<'c, C: Channel>(
    mux: &Mux<'c, C>,
    protocol: &str,
    metadata: &[u8],
    question: &[u8],
    limits: Limits,
) -> Result<Answer<'c, C>, Error> {
    let stream = mux.open_with(protocol, metadata).map_err(Error::Channel)?;
    stream.pack_from(limits.pack_from);
    let budget = Budget::new(limits.timeout);
    let left = budget.left()?.min(Duration::from_secs(u64::from(u32::MAX)));
    let sent = stream.send_question(question, Instant::now() + left);
    budget.left()?;
    if let Err(failure) = sent {
        return Err(if let Some(end) = stream.end() {
            ended(Some(end))
        } else if failure == Failure::PathLost {
            Error::CutShort(None)
        } else {
            Error::Channel(failure)
        });
    }
    Ok(Answer {
        stream: Some(stream),
        limits,
        budget,
        bytes: 0,
        error: None,
    })
}

/// A reading half that closes its stream when dropped before completion.
#[must_use]
pub struct Answer<'c, C: Channel> {
    stream: Option<Stream<'c, C>>,
    limits: Limits,
    budget: Budget,
    bytes: usize,
    error: Option<Error>,
}

impl<C: Channel> fmt::Debug for Answer<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("stream", &self.stream)
            .field("bytes", &self.bytes)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<C: Channel> Answer<'_, C> {
    /// Reads a part. `Ok(None)` certifies the complete answer, including the empty answer.
    ///
    /// # Errors
    ///
    /// A premature end, a peer rejection, or a configured limit. A failure is returned on subsequent reads too.
    pub fn next_part(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(stream) = &self.stream else {
            return self.error.clone().map_or(Ok(None), Err);
        };
        let next = self.budget.read(stream).and_then(|part| {
            if let Some(part) = &part {
                if part.len() > self.limits.max_part {
                    return Err(Error::Limit(Limit::Part(self.limits.max_part)));
                }
                if part.len() > self.limits.max_answer - self.bytes {
                    return Err(Error::Limit(Limit::Answer(self.limits.max_answer)));
                }
                self.bytes += part.len();
            }
            Ok(part)
        });
        match &next {
            Ok(Some(_)) => {}
            Ok(None) => {
                stream.release();
                self.stream = None;
            }
            Err(error) => {
                self.error = Some(error.clone());
                self.stream = None;
            }
        }
        next
    }

    /// Collects the remaining parts in order and returns them only on a finished answer.
    ///
    /// # Errors
    ///
    /// As [`Self::next_part`].
    pub fn read_all(mut self) -> Result<Vec<Vec<u8>>, Error> {
        let mut parts = Vec::new();
        while let Some(part) = self.next_part()? {
            parts.push(part);
        }
        Ok(parts)
    }
}

/// The server's side of a call. Dropping it closes the stream.
#[must_use]
pub struct Answerer<'s> {
    stream: &'s dyn LinkStream,
    settled: bool,
}

impl fmt::Debug for Answerer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answerer")
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

impl<'s> Answerer<'s> {
    /// Reads one bounded question and its finish from an accepted stream, including a service's `&dyn LinkStream`.
    ///
    /// # Errors
    ///
    /// A premature end, an invalid question count, or a question size or time limit. Closes the stream on failure.
    pub fn read(stream: &'s dyn LinkStream, limits: Limits) -> Result<(Vec<u8>, Self), Error> {
        let mut answer = Self {
            stream,
            settled: false,
        };
        let budget = Budget::new(limits.timeout);
        let question = (|| {
            let question = budget.read(stream)?.ok_or(Error::BadQuestion)?;
            if question.len() > limits.max_question {
                return Err(Error::Limit(Limit::Question(limits.max_question)));
            }
            if budget.read(stream)?.is_some() {
                return Err(Error::BadQuestion);
            }
            Ok(question)
        })();
        match question {
            Ok(question) => {
                // Not asked for here, what the handler set on the stream stands.
                if limits.pack_from.is_some() {
                    stream.pack_from(limits.pack_from);
                }
                Ok((question, answer))
            }
            Err(error) => {
                answer.refuse(&error.to_string());
                Err(error)
            }
        }
    }

    /// Sends a part as one mux message.
    ///
    /// # Errors
    ///
    /// The stream's failure or rejection, or a channel send failure.
    pub fn send(&self, part: &[u8]) -> Result<(), Error> {
        self.stream
            .send(part)
            .map_err(|failure| self.send_error(failure))
    }

    /// Marks the answer whole, then closes the stream. This also completes an empty answer.
    ///
    /// # Errors
    ///
    /// The stream's failure or rejection, or a channel send failure.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.stream
            .finish()
            .map_err(|failure| self.send_error(failure))?;
        self.settled = true;
        self.stream.close();
        Ok(())
    }

    /// Refuses the call with words, including after sending parts.
    pub fn refuse(&mut self, text: &str) {
        self.settled = true;
        self.stream.close_with(CloseReason::Refused, text);
    }

    /// Whether the stream ended while the answer was outstanding, including when the link went away.
    #[must_use]
    pub fn given_up(&self) -> bool {
        !self.settled && self.stream.life() != StreamLife::Open
    }

    /// Waits for the asker to give up. A timeout or a settled answer returns `false`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unsupported`] if the underlying stream cannot notify.
    pub fn wait_given_up(&self, timeout: Option<Duration>) -> Result<bool, Failure> {
        if self.settled {
            return Ok(false);
        }
        Ok(self.stream.end_signal()?.wait(timeout))
    }

    /// Polls for the asker to give up. A settled answer returns `false`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unsupported`] if the underlying stream cannot notify.
    pub fn poll_given_up(&self, context: &mut Context<'_>) -> Poll<Result<bool, Failure>> {
        if self.settled {
            return Poll::Ready(Ok(false));
        }
        self.stream.end_signal()?.poll(context).map(|()| Ok(true))
    }

    /// Waits for the asker to give up without a thread. A settled answer returns `false`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unsupported`] if the underlying stream cannot notify.
    pub async fn given_up_async(&self) -> Result<bool, Failure> {
        if self.settled {
            return Ok(false);
        }
        self.stream.end_signal()?.wait_async().await;
        Ok(true)
    }

    fn send_error(&self, failure: Failure) -> Error {
        self.stream
            .end()
            .map_or(Error::Channel(failure), |end| ended(Some(end)))
    }
}

impl Drop for Answerer<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.stream.close();
        }
    }
}
