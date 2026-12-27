//! What work used, as raw facts, and the units it is counted in.

use std::collections::BTreeMap;

use wire_mesh_kernel::wire::fields::{map, FieldError, Fields};
use wire_mesh_kernel::wire::value::CborValue;

/// The most entries that a list of what was used, or may be, has.
pub const MAX_USAGES: usize = 16;

/// The longest name of a model or of hardware, in bytes.
pub const MAX_NAME_BYTES: usize = 256;

const MODEL: &str = "model";
const HARDWARE: &str = "hardware";
const STORAGE: &str = "storage";

/// Why bytes or claims are not a request or a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormError {
    /// They are longer than one may be.
    TooLong,
    /// They break a rule of its form.
    Malformed(String),
}

impl std::fmt::Display for FormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormError::TooLong => f.write_str("it is too long"),
            FormError::Malformed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for FormError {}

impl From<FieldError> for FormError {
    fn from(error: FieldError) -> Self {
        FormError::Malformed(error.0)
    }
}

pub(crate) fn malformed(why: impl Into<String>) -> FormError {
    FormError::Malformed(why.into())
}

/// One thing that work used, or the most it may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Usage {
    /// Answers of a model.
    Model {
        /// The model, by a name that tells it from every other one, its precision included.
        model: String,
        /// Tokens it read that were not in a cache.
        input_tokens: u64,
        /// Tokens it took from a cache.
        cached_tokens: u64,
        /// Tokens it wrote.
        output_tokens: u64,
    },
    /// Time on hardware.
    Hardware {
        /// The hardware, by a name that tells its kind from every other one.
        hardware: String,
        /// How long it was held. Two pieces held at once count twice.
        milliseconds: u64,
    },
    /// Data kept.
    Storage {
        /// How much.
        bytes: u64,
        /// For how long.
        milliseconds: u64,
    },
}

/// What an amount is counted in. Amounts in two units are never added together.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// Tokens that this model read and that were not in a cache.
    InputTokens(String),
    /// Tokens that this model took from a cache.
    CachedTokens(String),
    /// Tokens that this model wrote.
    OutputTokens(String),
    /// Milliseconds on this hardware.
    HardwareMilliseconds(String),
    /// Bytes kept, times the milliseconds they were kept for.
    ByteMilliseconds,
}

const INPUT_TOKENS: &str = "input-tokens";
const CACHED_TOKENS: &str = "cached-tokens";
const OUTPUT_TOKENS: &str = "output-tokens";
const HARDWARE_MILLISECONDS: &str = "hardware-milliseconds";
const BYTE_MILLISECONDS: &str = "byte-milliseconds";

impl Unit {
    /// Its name in a record, with that of the model or the hardware it is of.
    #[must_use]
    pub fn name(&self) -> (&'static str, Option<&str>) {
        match self {
            Unit::InputTokens(model) => (INPUT_TOKENS, Some(model)),
            Unit::CachedTokens(model) => (CACHED_TOKENS, Some(model)),
            Unit::OutputTokens(model) => (OUTPUT_TOKENS, Some(model)),
            Unit::HardwareMilliseconds(hardware) => (HARDWARE_MILLISECONDS, Some(hardware)),
            Unit::ByteMilliseconds => (BYTE_MILLISECONDS, None),
        }
    }

    /// The unit that [`Unit::name`] names so.
    ///
    /// # Errors
    ///
    /// [`FormError`] when there is none. The name of a model or of hardware is not looked at.
    pub fn named(unit: &str, of: Option<String>) -> Result<Self, FormError> {
        Ok(match (unit, of) {
            (INPUT_TOKENS, Some(model)) => Unit::InputTokens(model),
            (CACHED_TOKENS, Some(model)) => Unit::CachedTokens(model),
            (OUTPUT_TOKENS, Some(model)) => Unit::OutputTokens(model),
            (HARDWARE_MILLISECONDS, Some(hardware)) => Unit::HardwareMilliseconds(hardware),
            (BYTE_MILLISECONDS, None) => Unit::ByteMilliseconds,
            (other, _) => return Err(malformed(format!("{other:?} is no unit, or not so named"))),
        })
    }
}

/// Whether a model or hardware may have `name`. `kind` says in the error which it is of.
pub(crate) fn check_name(kind: &str, name: &str) -> Result<(), FormError> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(malformed(format!(
            "the name of its {kind} is empty, longer than {MAX_NAME_BYTES} bytes or has a control character"
        )));
    }
    Ok(())
}

impl std::fmt::Display for Unit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unit::InputTokens(model) => write!(f, "input tokens of {model}"),
            Unit::CachedTokens(model) => write!(f, "cached tokens of {model}"),
            Unit::OutputTokens(model) => write!(f, "output tokens of {model}"),
            Unit::HardwareMilliseconds(hardware) => write!(f, "milliseconds of {hardware}"),
            Unit::ByteMilliseconds => f.write_str("byte-milliseconds"),
        }
    }
}

impl Usage {
    /// What tells it from the others in a list, and orders it among them.
    fn subject(&self) -> (&'static str, &str) {
        match self {
            Usage::Model { model, .. } => (MODEL, model),
            Usage::Hardware { hardware, .. } => (HARDWARE, hardware),
            Usage::Storage { .. } => (STORAGE, ""),
        }
    }

    fn amounts(&self) -> impl Iterator<Item = u64> {
        let (first, others) = match self {
            Usage::Model {
                input_tokens,
                cached_tokens,
                output_tokens,
                ..
            } => (*input_tokens, [Some(*cached_tokens), Some(*output_tokens)]),
            Usage::Hardware { milliseconds, .. } => (*milliseconds, [None, None]),
            Usage::Storage {
                bytes,
                milliseconds,
            } => (*bytes, [Some(*milliseconds), None]),
        };
        std::iter::once(first).chain(others.into_iter().flatten())
    }

    /// This with each number no larger than the one `limit` has for it, or `None` when `limit` is about something else.
    fn capped(&self, limit: &Usage) -> Option<Usage> {
        match (self, limit) {
            (
                Usage::Model {
                    model,
                    input_tokens,
                    cached_tokens,
                    output_tokens,
                },
                Usage::Model {
                    model: allowed,
                    input_tokens: most_input,
                    cached_tokens: most_cached,
                    output_tokens: most_output,
                },
            ) if model == allowed => Some(Usage::Model {
                model: model.clone(),
                input_tokens: *input_tokens.min(most_input),
                cached_tokens: *cached_tokens.min(most_cached),
                output_tokens: *output_tokens.min(most_output),
            }),
            (
                Usage::Hardware {
                    hardware,
                    milliseconds,
                },
                Usage::Hardware {
                    hardware: allowed,
                    milliseconds: most,
                },
            ) if hardware == allowed => Some(Usage::Hardware {
                hardware: hardware.clone(),
                milliseconds: *milliseconds.min(most),
            }),
            (
                Usage::Storage {
                    bytes,
                    milliseconds,
                },
                Usage::Storage {
                    bytes: most_bytes,
                    milliseconds: most_milliseconds,
                },
            ) => Some(Usage::Storage {
                bytes: *bytes.min(most_bytes),
                milliseconds: *milliseconds.min(most_milliseconds),
            }),
            _ => None,
        }
    }

    fn value(&self) -> CborValue {
        let kind = CborValue::Text(self.subject().0.to_owned());
        match self {
            Usage::Model {
                model,
                input_tokens,
                cached_tokens,
                output_tokens,
            } => map([
                ("kind", Some(kind)),
                ("model", Some(CborValue::Text(model.clone()))),
                ("input-tokens", Some(CborValue::UInt(*input_tokens))),
                ("cached-tokens", Some(CborValue::UInt(*cached_tokens))),
                ("output-tokens", Some(CborValue::UInt(*output_tokens))),
            ]),
            Usage::Hardware {
                hardware,
                milliseconds,
            } => map([
                ("kind", Some(kind)),
                ("hardware", Some(CborValue::Text(hardware.clone()))),
                ("milliseconds", Some(CborValue::UInt(*milliseconds))),
            ]),
            Usage::Storage {
                bytes,
                milliseconds,
            } => map([
                ("kind", Some(kind)),
                ("bytes", Some(CborValue::UInt(*bytes))),
                ("milliseconds", Some(CborValue::UInt(*milliseconds))),
            ]),
        }
    }

    fn read(value: CborValue) -> Result<Self, FormError> {
        let mut fields = Fields::of(value)?;
        let usage = match fields.text("kind")?.as_str() {
            MODEL => Usage::Model {
                model: fields.text("model")?,
                input_tokens: fields.uint("input-tokens")?,
                cached_tokens: fields.uint("cached-tokens")?,
                output_tokens: fields.uint("output-tokens")?,
            },
            HARDWARE => Usage::Hardware {
                hardware: fields.text("hardware")?,
                milliseconds: fields.uint("milliseconds")?,
            },
            STORAGE => Usage::Storage {
                bytes: fields.uint("bytes")?,
                milliseconds: fields.uint("milliseconds")?,
            },
            other => return Err(malformed(format!("{other:?} is no kind of usage"))),
        };
        fields.finish()?;
        Ok(usage)
    }
}

/// A list of [`Usage`], at least one and each about something else, in the one order it is signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usages(Vec<Usage>);

impl Usages {
    /// The list of `usages`, in any order.
    ///
    /// # Errors
    ///
    /// [`FormError`] when there are none or more than [`MAX_USAGES`], when two are about one thing, when a name is empty, longer than [`MAX_NAME_BYTES`] or has a control character, or when a number is above 2^53 - 1.
    pub fn new(usages: impl IntoIterator<Item = Usage>) -> Result<Self, FormError> {
        let mut usages: Vec<Usage> = usages.into_iter().collect();
        usages.sort_by(|a, b| a.subject().cmp(&b.subject()));
        Self::ordered(usages)
    }

    fn ordered(usages: Vec<Usage>) -> Result<Self, FormError> {
        if usages.is_empty() || usages.len() > MAX_USAGES {
            return Err(malformed(format!(
                "it does not name 1 to {MAX_USAGES} things used"
            )));
        }
        for usage in &usages {
            let (kind, name) = usage.subject();
            if kind != STORAGE {
                check_name(kind, name)?;
            }
            if usage
                .amounts()
                .any(|amount| amount > wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER)
            {
                return Err(malformed("an amount is above 2^53 - 1"));
            }
        }
        if !usages
            .windows(2)
            .all(|pair| pair[0].subject() < pair[1].subject())
        {
            return Err(malformed("what it names is out of order or repeats itself"));
        }
        Ok(Usages(usages))
    }

    /// What is in it, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Usage> {
        self.0.iter()
    }

    /// Whether no number in it is above the one in `limits`, and everything in it is there too.
    #[must_use]
    pub fn within(&self, limits: &Usages) -> bool {
        self.0.iter().all(|usage| {
            limits
                .0
                .iter()
                .any(|limit| usage.capped(limit).as_ref() == Some(usage))
        })
    }

    /// How much of it counts, in each unit: every number up to the one in `limits`, and nothing of what `limits` does not name.
    #[must_use]
    pub fn counted(&self, limits: &Usages) -> BTreeMap<Unit, u128> {
        let capped = self
            .0
            .iter()
            .filter_map(|usage| limits.0.iter().find_map(|limit| usage.capped(limit)));
        let mut counted = BTreeMap::new();
        for usage in capped {
            match usage {
                Usage::Model {
                    model,
                    input_tokens,
                    cached_tokens,
                    output_tokens,
                } => {
                    counted.insert(Unit::InputTokens(model.clone()), input_tokens.into());
                    counted.insert(Unit::CachedTokens(model.clone()), cached_tokens.into());
                    counted.insert(Unit::OutputTokens(model), output_tokens.into());
                }
                Usage::Hardware {
                    hardware,
                    milliseconds,
                } => {
                    counted.insert(Unit::HardwareMilliseconds(hardware), milliseconds.into());
                }
                Usage::Storage {
                    bytes,
                    milliseconds,
                } => {
                    let product = u128::from(bytes) * u128::from(milliseconds);
                    counted.insert(Unit::ByteMilliseconds, product);
                }
            }
        }
        counted.retain(|_, amount| *amount > 0);
        counted
    }

    pub(crate) fn value(&self) -> CborValue {
        CborValue::Array(self.0.iter().map(Usage::value).collect())
    }

    pub(crate) fn read(values: Vec<CborValue>) -> Result<Self, FormError> {
        Self::ordered(
            values
                .into_iter()
                .map(Usage::read)
                .collect::<Result<_, _>>()?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(name: &str, output_tokens: u64) -> Usage {
        Usage::Model {
            model: name.to_owned(),
            input_tokens: 0,
            cached_tokens: 0,
            output_tokens,
        }
    }

    fn storage(bytes: u64, milliseconds: u64) -> Usage {
        Usage::Storage {
            bytes,
            milliseconds,
        }
    }

    #[test]
    fn one_list_has_one_order() {
        let one = Usages::new([storage(1, 1), model("b", 1), model("a", 1)]).expect("a list");
        let other = Usages::new([model("a", 1), storage(1, 1), model("b", 1)]).expect("a list");
        assert_eq!(one, other);
        let CborValue::Array(mut values) = one.value() else {
            panic!("not a list");
        };
        assert_eq!(Usages::read(values.clone()).expect("read"), one);
        values.reverse();
        assert!(Usages::read(values).is_err());
    }

    #[test]
    fn a_list_that_breaks_a_rule_is_refused() {
        let refused: [Vec<Usage>; 7] = [
            vec![],
            vec![model("a", 1), model("a", 2)],
            vec![storage(1, 1), storage(2, 2)],
            vec![model("", 1)],
            vec![model("a\n", 1)],
            vec![model(&"a".repeat(MAX_NAME_BYTES + 1), 1)],
            vec![model("a", 1 << 53)],
        ];
        for usages in refused {
            assert!(Usages::new(usages.clone()).is_err(), "{usages:?}");
        }
        let many = (0..=MAX_USAGES).map(|n| model(&n.to_string(), 1));
        assert!(Usages::new(many).is_err());
    }

    #[test]
    fn each_number_counts_up_to_its_own_limit() {
        let limits = Usages::new([model("a", 10), storage(100, 10)]).expect("a list");
        let used = Usages::new([model("a", 11), storage(5, 1000)]).expect("a list");
        assert!(!used.within(&limits));
        assert_eq!(
            used.counted(&limits),
            BTreeMap::from([
                (Unit::OutputTokens("a".to_owned()), 10),
                (Unit::ByteMilliseconds, 50),
            ])
        );
    }

    #[test]
    fn what_the_limits_do_not_name_counts_for_nothing() {
        let limits = Usages::new([model("a", 10)]).expect("a list");
        let used = Usages::new([model("b", 1), storage(1, 1)]).expect("a list");
        assert!(!used.within(&limits));
        assert!(used.counted(&limits).is_empty());
    }

    #[test]
    fn the_largest_storage_is_counted_exactly() {
        let most = (1 << 53) - 1;
        let usages = Usages::new([storage(most, most)]).expect("a list");
        assert!(usages.within(&usages));
        assert_eq!(
            usages.counted(&usages)[&Unit::ByteMilliseconds],
            u128::from(most) * u128::from(most)
        );
    }
}
