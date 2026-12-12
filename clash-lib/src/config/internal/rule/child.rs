use super::{RULE_PARAMS, RuleType, proto_supports_params};
use crate::Error;

impl RuleType {
    /// Classical entries and composite leaves inherit their target.
    pub(crate) fn parse_child(line: &str) -> Result<Self, Error> {
        let (proto, rest) = line.split_once(',').ok_or_else(|| {
            Error::InvalidConfig(format!("invalid rule line (no comma): {line}"))
        })?;
        let proto = proto.trim();
        let (payload, params) = if proto_supports_params(proto) {
            split_trailing_params(rest)
        } else {
            (rest.trim(), None)
        };
        Self::new(proto, payload, "", params)
    }

    /// Validate static expressions before runtime resources are initialized.
    pub(crate) fn validate_static(&self, has_asn: bool) -> Result<(), Error> {
        if let Self::Composite { operator, expression, .. } = self {
            let children = parse_children(expression, |rule| rule.validate_static(has_asn))?;
            if operator.eq_ignore_ascii_case("NOT") && children.len() != 1 {
                return Err(Error::InvalidConfig(
                    "NOT operator requires exactly one sub-expression".to_owned(),
                ));
            }
        }
        self.validate_asn_database(has_asn)
    }
}

pub(crate) fn parse_children<T>(
    expression: &str,
    mut parse: impl FnMut(RuleType) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let input = expression.trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| Error::InvalidConfig(format!(
            "composite expression must be wrapped in parentheses: {expression}"
        )))?;
    let mut expressions = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_whitespace() || chars[i] == ',' {
            i += 1;
            continue;
        }
        if chars[i] != '(' {
            return Err(Error::InvalidConfig(format!(
                "expected '(' at position {i} in: {input}"
            )));
        }
        let start = i;
        i = expression_end(&chars, start).ok_or_else(|| {
            Error::InvalidConfig(format!("unbalanced parentheses in: {input}"))
        })?;
        let child: String = chars[start + 1..i - 1].iter().collect();
        expressions.push(parse(RuleType::parse_child(&child)?)?);
    }
    if expressions.is_empty() {
        return Err(Error::InvalidConfig("no sub-expressions found".to_owned()));
    }
    Ok(expressions)
}

/// Find the end of a structural expression, respecting regex escapes, groups
/// and character classes within DOMAIN-REGEX leaves.
fn expression_end(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    let mut depth = 0;
    let mut regex_depth = None;
    let mut escaped = false;
    // Per-class prefix: 0 = empty, 1 = leading '^', 2 = an item consumed.
    let mut classes = Vec::new();
    while i < chars.len() {
        if regex_depth.is_some() {
            if escaped {
                escaped = false;
                if let Some(state) = classes.last_mut() {
                    *state = 2;
                }
                i += 1;
                continue;
            }
            if chars[i] == '\\' {
                escaped = true;
                i += 1;
                continue;
            }
            // Rust regex classes can nest and can begin with a literal
            // ']' (also after '^'). Parentheses inside them are literal.
            if chars[i] == '[' {
                if let Some(state) = classes.last_mut() {
                    *state = 2;
                }
                classes.push(0);
                i += 1;
                continue;
            }
            if let Some(state) = classes.last_mut() {
                if chars[i] == ']' && *state == 2 {
                    classes.pop();
                } else if chars[i] == '^' && *state == 0 {
                    *state = 1;
                } else {
                    *state = 2;
                }
                i += 1;
                continue;
            }
        }
        if chars[i] == '(' {
            depth += 1;
            if regex_depth.is_none() {
                let is_regex = chars[i + 1..]
                    .iter()
                    .take_while(|&&ch| ch != ',' && ch != '(' && ch != ')')
                    .filter(|ch| !ch.is_whitespace())
                    .map(|ch| ch.to_ascii_uppercase())
                    .eq("DOMAIN-REGEX".chars());
                if is_regex {
                    regex_depth = Some(depth);
                }
            }
        } else if chars[i] == ')' {
            if regex_depth == Some(depth) {
                regex_depth = None;
            }
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

/// Peel recognised trailing `,param` tokens off the end of a rule body,
/// returning the payload and the params (in source order).
fn split_trailing_params(rest: &str) -> (&str, Option<Vec<&str>>) {
    let mut payload = rest.trim();
    let mut params = Vec::new();

    while let Some(comma) = payload.rfind(',') {
        let candidate = payload[comma + 1..].trim();
        if !RULE_PARAMS.iter().any(|&p| p.eq_ignore_ascii_case(candidate)) {
            break;
        }
        params.push(candidate);
        payload = payload[..comma].trim_end();
    }

    params.reverse();
    if params.is_empty() {
        (payload, None)
    } else {
        (payload, Some(params))
    }
}
