//! Checks `conformance/spec/*.md` against itself and against the vectors.
//!
//! The grammar is the content of every fenced `cddl` block in those files, taken together. It must parse, define each rule once and refer to no rule it does not define. Every vector's wire bytes must then match the rule that describes them, every deliberately invalid vector must not, and every frame kind must be matched by at least one vector.
//!
//! The grammar cannot express the verifier obligations the prose states (a signature, an expiry, an ordering), so those are not checked here: the vector sections and the crates' own tests are.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cddl_cat::cbor::validate_cbor;
use cddl_cat::context::BasicContext;
use cddl_cat::flatten::flatten_from_str;
use cddl_cat::ivt::{Control, Literal, Node};

const FENCE_OPEN: &str = "```cddl";
const FENCE_CLOSE: &str = "```";

/// The socket every frame kind plugs into.
const FRAME_SOCKET: &str = "frame-variant";

/// The socket every management command's parameters plug into. Its first member accepts any map, so matching the socket proves nothing about a command: [`Specification::check_frame`] matches the rule that names the command's verb.
const COMMAND_SOCKET: &str = "manage-command-params";

/// The rules of the specification, parsed.
pub struct Specification {
    rules: BasicContext,
    /// Each command verb the grammar defines, with the rule that defines its parameters.
    commands: BTreeMap<String, String>,
    /// The members of [`FRAME_SOCKET`].
    frame_kinds: BTreeSet<String>,
}

/// The text of every fenced `cddl` block of one Markdown file.
fn grammar_blocks(markdown: &str, file: &str) -> Result<String, String> {
    let mut grammar = String::new();
    let mut inside = false;
    for line in markdown.lines() {
        match (inside, line) {
            (false, FENCE_OPEN) => inside = true,
            (true, FENCE_CLOSE) => inside = false,
            (true, _) => {
                grammar.push_str(line);
                grammar.push('\n');
            }
            (false, _) => {}
        }
    }
    if inside {
        return Err(format!("{file} has an unclosed {FENCE_OPEN} block"));
    }
    Ok(grammar)
}

/// The rule name a socket is given once its extensions are folded into it. No rule of the grammar can already have it, since a dot is used in none.
fn socket_rule(socket: &str) -> String {
    format!("socket.{socket}")
}

/// Folds every `$socket /= a / b` extension, and the `$socket = a` that may start it, into one ordinary choice rule, because the parser reads neither sockets nor `/=`. An extension must stand on one line.
fn fold_sockets(grammar: &str) -> (String, BTreeMap<String, Vec<String>>) {
    let mut sockets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rest = String::new();
    for line in grammar.lines() {
        let extension = line
            .strip_prefix('$')
            .and_then(|text| text.split_once(" /= ").or_else(|| text.split_once(" = ")));
        match extension {
            Some((socket, members)) => sockets
                .entry(socket.trim().to_owned())
                .or_default()
                .extend(members.split(" / ").map(|member| member.trim().to_owned())),
            None => {
                rest.push_str(line);
                rest.push('\n');
            }
        }
    }
    for (socket, members) in &sockets {
        rest = rest.replace(&format!("${socket}"), &socket_rule(socket));
        rest.push_str(&format!(
            "{} = {}\n",
            socket_rule(socket),
            members.join(" / ")
        ));
    }
    (rest, sockets)
}

/// Anchors every `.regexp` pattern at both ends. RFC 8610 section 3.8.3 takes the pattern language of XML Schema, where a pattern describes the whole string, while the parser hands it to a search that a match anywhere satisfies.
fn anchor_patterns(grammar: &str) -> String {
    const CONTROL: &str = ".regexp \"";
    let mut parts = grammar.split(CONTROL);
    let mut out = parts.next().map(str::to_owned).unwrap_or_default();
    for part in parts {
        // A part without a closing quote is left as it is, for the parser to refuse.
        let Some((pattern, rest)) = part.split_once('"') else {
            out.push_str(CONTROL);
            out.push_str(part);
            continue;
        };
        out.push_str(&format!("{CONTROL}^(?:{pattern})$\"{rest}"));
    }
    out
}

/// The rule names a grammar defines, in order, one for each definition. A definition starts in the first column.
fn defined_names(grammar: &str) -> Vec<&str> {
    grammar
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
        .filter_map(|line| line.split_once('='))
        .map(|(name, _)| name.trim())
        .collect()
}

/// Calls `visit` with the name of every rule `node` refers to.
fn visit_references<'a>(node: &'a Node, visit: &mut impl FnMut(&'a str)) {
    match node {
        Node::Rule(rule) | Node::Unwrap(rule) | Node::Choiceify(rule) => {
            visit(&rule.name);
            for argument in &rule.generic_args {
                visit_references(argument, visit);
            }
        }
        Node::Choice(choice) => choice
            .options
            .iter()
            .for_each(|n| visit_references(n, visit)),
        Node::Map(map) => map.members.iter().for_each(|n| visit_references(n, visit)),
        Node::Array(array) | Node::ChoiceifyInline(array) => {
            array
                .members
                .iter()
                .for_each(|n| visit_references(n, visit));
        }
        Node::Group(group) => group
            .members
            .iter()
            .for_each(|n| visit_references(n, visit)),
        Node::KeyValue(pair) => {
            visit_references(&pair.key, visit);
            visit_references(&pair.value, visit);
        }
        Node::Occur(occur) => visit_references(&occur.node, visit),
        Node::Range(range) => {
            visit_references(&range.start, visit);
            visit_references(&range.end, visit);
        }
        Node::Control(Control::Size(size)) => {
            visit_references(&size.target, visit);
            visit_references(&size.size, visit);
        }
        Node::Control(_) | Node::Literal(_) | Node::PreludeType(_) => {}
    }
}

/// The literal text a map rule requires under `key`, if it requires one.
fn literal_member<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    let Node::Map(map) = node else { return None };
    map.members.iter().find_map(|member| {
        let Node::KeyValue(pair) = member else {
            return None;
        };
        match (pair.key.as_ref(), pair.value.as_ref()) {
            (Node::Literal(Literal::Text(name)), Node::Literal(Literal::Text(value)))
                if name == key =>
            {
                Some(value.as_str())
            }
            _ => None,
        }
    })
}

fn text_member<'a>(value: &'a ciborium::Value, key: &str) -> Option<&'a ciborium::Value> {
    value
        .as_map()?
        .iter()
        .find(|(name, _)| name.as_text() == Some(key))
        .map(|(_, member)| member)
}

fn decode(bytes: &[u8]) -> Result<ciborium::Value, String> {
    ciborium::from_reader(bytes).map_err(|e| format!("not CBOR: {e}"))
}

impl Specification {
    /// Reads and parses the grammar of every Markdown file directly in `dir`.
    ///
    /// # Errors
    ///
    /// When a file cannot be read, when there is no grammar at all, and when the grammar does not parse, defines a rule twice or refers to a rule it does not define.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot list {}: {e}", dir.display()))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        files.retain(|path| path.extension().is_some_and(|ext| ext == "md"));
        files.sort();
        let mut grammar = String::new();
        for path in files {
            let markdown = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            grammar.push_str(&grammar_blocks(&markdown, &path.display().to_string())?);
        }
        Self::parse(&grammar)
    }

    fn parse(grammar: &str) -> Result<Self, String> {
        let (grammar, sockets) = fold_sockets(grammar);
        let mut seen = BTreeSet::new();
        for name in defined_names(&grammar) {
            if !seen.insert(name) {
                return Err(format!("rule {name} is defined more than once"));
            }
        }
        if seen.is_empty() {
            return Err("the specification defines no rule".to_owned());
        }
        let rules =
            flatten_from_str(&anchor_patterns(&grammar)).map_err(|e| format!("grammar: {e}"))?;
        for (name, rule) in &rules {
            let mut undefined = None;
            visit_references(&rule.node, &mut |reference| {
                if !rules.contains_key(reference) {
                    undefined = Some(reference);
                }
            });
            if let Some(reference) = undefined {
                return Err(format!("rule {name} refers to undefined rule {reference}"));
            }
        }
        let members = |socket: &str| sockets.get(socket).cloned().unwrap_or_default();
        let commands = members(COMMAND_SOCKET)
            .into_iter()
            .filter_map(|name| {
                let verb = literal_member(&rules.get(&name)?.node, "verb")?.to_owned();
                Some((verb, name))
            })
            .collect();
        Ok(Self {
            frame_kinds: members(FRAME_SOCKET).into_iter().collect(),
            commands,
            rules: BasicContext::new(rules),
        })
    }

    fn matches(&self, rule: &str, value: &ciborium::Value) -> Result<(), String> {
        let definition = self
            .rules
            .rules
            .get(rule)
            .ok_or_else(|| format!("the specification does not define {rule}"))?;
        validate_cbor(definition, value, &self.rules)
            .map_err(|e| format!("does not match {rule}: {e}"))
    }

    /// Whether `bytes` are one CBOR item matching `rule`.
    pub fn check(&self, rule: &str, bytes: &[u8]) -> Result<(), String> {
        self.matches(rule, &decode(bytes)?)
    }

    /// Whether `bytes` are a frame the specification defines, and if so which kind. A management request whose parameters name a verb must also match that verb's own rule.
    pub fn check_frame(&self, bytes: &[u8]) -> Result<&str, String> {
        let frame = decode(bytes)?;
        self.matches("frame", &frame)?;
        if let Some(params) =
            text_member(&frame, "command").and_then(|command| text_member(command, "params"))
        {
            let rule = text_member(params, "verb")
                .and_then(ciborium::Value::as_text)
                .and_then(|verb| self.commands.get(verb));
            if let Some(rule) = rule {
                self.matches(rule, params)?;
            }
        }
        self.frame_kinds
            .iter()
            .find(|kind| self.matches(kind, &frame).is_ok())
            .map(String::as_str)
            .ok_or_else(|| "matches frame but none of its kinds".to_owned())
    }

    /// The frame kinds the specification defines that are not in `covered`.
    pub fn uncovered<'a>(&'a self, covered: &BTreeSet<String>) -> Vec<&'a str> {
        self.frame_kinds
            .iter()
            .filter(|kind| !covered.contains(*kind))
            .map(String::as_str)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(value: &ciborium::Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).expect("encode");
        bytes
    }

    fn map(entries: &[(&str, ciborium::Value)]) -> ciborium::Value {
        ciborium::Value::Map(
            entries
                .iter()
                .map(|(key, value)| ((*key).into(), value.clone()))
                .collect(),
        )
    }

    const GRAMMAR: &str = r#"
$frame-variant /= request
$frame-variant /= ping
frame = $frame-variant
request = { type: "request", command: { params: $manage-command-params } }
ping = { type: "ping" }
$manage-command-params = {* tstr => any}
$manage-command-params /= resize / kill
resize = { verb: "resize", rows: uint }
kill = { verb: "kill" }
"#;

    fn refusal(grammar: &str) -> String {
        Specification::parse(grammar).err().expect("refused")
    }

    #[test]
    fn only_fenced_grammar_is_read() {
        let markdown = "prose = no\n\n```text\nnot = this\n```\n\n```cddl\na = uint\n```\n";
        assert_eq!(grammar_blocks(markdown, "f.md"), Ok("a = uint\n".into()));
        assert!(grammar_blocks("```cddl\na = uint\n", "f.md").is_err());
    }

    #[test]
    fn a_grammar_that_is_empty_repeated_or_incomplete_is_refused() {
        assert!(refusal("").contains("no rule"));
        assert!(refusal("a = uint\na = tstr\n").contains("more than once"));
        assert!(refusal("a = { b: missing }\n").contains("undefined rule missing"));
        assert!(refusal("a = { b: \n").contains("grammar"));
    }

    #[test]
    fn a_pattern_describes_the_whole_string() {
        let spec = Specification::parse("a = tstr .regexp \"[a-z]+\"\n").expect("grammar");
        assert_eq!(spec.check("a", &cbor(&"ab".into())), Ok(()));
        for text in ["1ab", "ab1", "ab\n"] {
            assert!(spec.check("a", &cbor(&text.into())).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_frame_is_named_by_the_kind_it_matches() {
        let spec = Specification::parse(GRAMMAR).expect("grammar");
        let ping = cbor(&map(&[("type", "ping".into())]));
        assert_eq!(spec.check_frame(&ping), Ok("ping"));
        assert_eq!(
            spec.uncovered(&BTreeSet::from(["ping".to_owned()])),
            ["request"]
        );
        let unknown = cbor(&map(&[("type", "pong".into())]));
        assert!(spec.check_frame(&unknown).is_err());
    }

    #[test]
    fn a_command_must_match_the_rule_that_defines_its_verb() {
        let spec = Specification::parse(GRAMMAR).expect("grammar");
        let request = |params: ciborium::Value| {
            cbor(&map(&[
                ("type", "request".into()),
                ("command", map(&[("params", params)])),
            ]))
        };
        let resize =
            |rows: ciborium::Value| request(map(&[("verb", "resize".into()), ("rows", rows)]));
        assert_eq!(spec.check_frame(&resize(1.into())), Ok("request"));
        assert!(spec
            .check_frame(&resize("one".into()))
            .is_err_and(|e| e.contains("resize")));
        // A verb the specification does not define is the open part of the socket.
        assert_eq!(
            spec.check_frame(&request(map(&[("verb", "other".into())]))),
            Ok("request")
        );
    }
}
