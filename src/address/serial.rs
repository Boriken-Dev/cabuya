//! The settings of a serial line, as an address writes them.

use core::fmt;

use coqui_transport_serial::{DataBits, FlowControl, Parity, StopBits};

/// Why a serial setting could not be read. It never quotes the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SerialError {
    /// The key is none of `baud`, `data_bits`, `parity`, `stop_bits` and `flow_control`.
    UnknownSetting,
    /// The setting does not take the value.
    Value {
        /// The setting.
        setting: &'static str,
        /// What it takes.
        expected: &'static str,
    },
}

impl fmt::Display for SerialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSetting => f.write_str(
                "a serial setting is none of baud, data_bits, parity, stop_bits, flow_control",
            ),
            Self::Value { setting, expected } => {
                write!(f, "the value of `{setting}` is not {expected}")
            }
        }
    }
}

impl core::error::Error for SerialError {}

/// The settings of a serial line. One left out takes the port's default: 115200 baud, 8 data bits, no parity, 1 stop bit, no flow
/// control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SerialOptions {
    /// Bits per second. Not zero.
    pub baud: Option<u32>,
    /// Data bits per character, 5 to 8. The framing needs 8.
    pub data_bits: Option<DataBits>,
    /// The parity bit.
    pub parity: Option<Parity>,
    /// Stop bits after each character.
    pub stop_bits: Option<StopBits>,
    /// `none` or `hardware`: software flow control takes bytes the framing carries.
    pub flow_control: Option<FlowControl>,
}

impl SerialOptions {
    /// Sets `key` from its text.
    ///
    /// # Errors
    ///
    /// [`SerialError`] for a key that is no setting, or a value the setting does not take.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), SerialError> {
        let bad = |setting, expected| SerialError::Value { setting, expected };
        match key {
            "baud" => {
                self.baud = Some(
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|baud| *baud > 0)
                        .ok_or_else(|| bad("baud", "a bit rate above 0"))?,
                );
            }
            "data_bits" => {
                self.data_bits = Some(match value {
                    "5" => DataBits::Five,
                    "6" => DataBits::Six,
                    "7" => DataBits::Seven,
                    "8" => DataBits::Eight,
                    _ => return Err(bad("data_bits", "5, 6, 7 or 8")),
                });
            }
            "parity" => {
                self.parity = Some(match value {
                    "none" => Parity::None,
                    "odd" => Parity::Odd,
                    "even" => Parity::Even,
                    _ => return Err(bad("parity", "none, odd or even")),
                });
            }
            "stop_bits" => {
                self.stop_bits = Some(match value {
                    "1" => StopBits::One,
                    "2" => StopBits::Two,
                    _ => return Err(bad("stop_bits", "1 or 2")),
                });
            }
            "flow_control" => {
                self.flow_control = Some(match value {
                    "none" => FlowControl::None,
                    "hardware" => FlowControl::Hardware,
                    _ => return Err(bad("flow_control", "none or hardware")),
                });
            }
            _ => return Err(SerialError::UnknownSetting),
        }
        Ok(())
    }

    /// These, with what `fallback` sets where this sets nothing.
    #[must_use]
    pub fn or(self, fallback: Self) -> Self {
        Self {
            baud: self.baud.or(fallback.baud),
            data_bits: self.data_bits.or(fallback.data_bits),
            parity: self.parity.or(fallback.parity),
            stop_bits: self.stop_bits.or(fallback.stop_bits),
            flow_control: self.flow_control.or(fallback.flow_control),
        }
    }
}
