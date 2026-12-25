//! The refusal construction contract, run by build.rs on the tree being built.
//! This parser reads Rust tokens rather than matching comments or a maintained
//! list of error variants. The compiler checks construction and propagation types.
use std::{fs, path::Path};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimitiveSignature {
    pub function: String,
    pub category: String,
    pub line: usize,
    pub key: String,
}

fn production_source(path: &str, source: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    let test_path = path
        .split('/')
        .any(|part| part == "test" || part == "tests")
        || matches!(name, "test.rs" | "tests.rs")
        || name.ends_with("_test.rs")
        || name.ends_with("_tests.rs");
    let mut bytes = source.as_bytes().to_vec();
    let blank = |bytes: &mut [u8]| {
        for byte in bytes {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
    };
    if test_path {
        blank(&mut bytes);
        return String::from_utf8(bytes).expect("blanked UTF-8");
    }
    let located = located_tokens(source);
    let tokens = located
        .iter()
        .map(|(word, _)| word.clone())
        .collect::<Vec<_>>();
    let mut index = 0;
    while index + 2 < tokens.len() {
        if tokens[index] != "#" {
            index += 1;
            continue;
        }
        let inner = tokens[index + 1] == "!";
        let opening = index + if inner { 2 } else { 1 };
        if tokens.get(opening).map(String::as_str) != Some("[") {
            index += 1;
            continue;
        }
        let Some(end) = closing(&tokens, opening) else {
            break;
        };
        let attribute = &tokens[opening + 1..end];
        let test_only = attribute == ["test"]
            || (attribute.starts_with(&["cfg".into(), "(".into()])
                && attribute.last().is_some_and(|word| word == ")")
                && requires_test(&attribute[2..attribute.len() - 1]));
        if !test_only {
            index = end + 1;
            continue;
        }
        if inner {
            if index == 0 {
                blank(&mut bytes);
                break;
            }
            index = end + 1;
            continue;
        }
        let mut finish = end + 1;
        while finish < tokens.len() && tokens[finish] != ";" && tokens[finish] != "{" {
            if matches!(tokens[finish].as_str(), "(" | "[") {
                let Some(end) = closing(&tokens, finish) else {
                    break;
                };
                finish = end;
            }
            finish += 1;
        }
        if finish < tokens.len() {
            if tokens[finish] == "{" {
                let Some(end) = closing(&tokens, finish) else {
                    break;
                };
                finish = end;
            }
            blank(&mut bytes[located[index].1..located[finish].1 + 1]);
        }
        index = finish + 1;
    }
    String::from_utf8(bytes).expect("complete Rust items were blanked at token boundaries")
}

fn requires_test(tokens: &[String]) -> bool {
    if tokens == ["test"] {
        return true;
    }
    if tokens.len() >= 3 && tokens[1] == "(" && tokens.last().is_some_and(|word| word == ")") {
        let terms = fields(&tokens[2..tokens.len() - 1]);
        return match tokens[0].as_str() {
            "all" => terms.iter().any(|term| requires_test(term)),
            "any" => !terms.is_empty() && terms.iter().all(|term| requires_test(term)),
            _ => false,
        };
    }
    false
}

/// Diagnostic inventory of primitive error producer contracts. An output String
/// or a classifier returning &str is not an error; only the Result error slot
/// (including a nested Result in the returned output) is inspected.
pub fn primitive_source(source: &str) -> Vec<PrimitiveSignature> {
    let production = production_source("", source);
    let source = production.as_str();
    let located = located_tokens(source);
    let tokens: Vec<String> = located.iter().map(|(word, _)| word.clone()).collect();
    let mut error_aliases = std::collections::BTreeMap::new();
    let mut result_aliases = std::collections::BTreeMap::new();
    let mut aliases = Vec::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if tokens[index] == "type"
            && tokens[index + 1]
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        {
            let (equal, end) = alias_bounds(&tokens, index + 2);
            if let Some(equal) = equal {
                aliases.push((tokens[index + 1].clone(), tokens[equal + 1..end].to_vec()));
            }
        }
        if tokens[index] == "use" {
            let end = tokens[index + 1..]
                .iter()
                .position(|word| word == ";")
                .map(|end| index + 1 + end)
                .unwrap_or(tokens.len());
            let import = &tokens[index + 1..end];
            for at in 0..import.len().saturating_sub(3) {
                if import[at..].starts_with(&["io".into(), ":".into(), ":".into(), "Result".into()])
                {
                    let name = if import.get(at + 4).is_some_and(|word| word == "as") {
                        import.get(at + 5).map(String::as_str).unwrap_or("Result")
                    } else {
                        "Result"
                    };
                    result_aliases.insert(name.to_owned(), vec!["io::Error".to_owned()]);
                }
            }
        }
    }
    for _ in 0..=aliases.len() {
        let mut changed = false;
        for (name, rhs) in &aliases {
            if let Some(kind) = primitive_kind(rhs, &error_aliases) {
                if error_aliases.get(name) != Some(&kind) {
                    error_aliases.insert(name.clone(), kind);
                    changed = true;
                }
            }
            let kinds = primitive_results(rhs, &error_aliases, &result_aliases);
            if !kinds.is_empty() && result_aliases.get(name) != Some(&kinds) {
                result_aliases.insert(name.clone(), kinds);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut found = Vec::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if tokens[index] != "fn" || tokens[index + 1] == "(" {
            continue;
        }
        let mut arguments = index + 2;
        if tokens.get(arguments).is_some_and(|word| word == "<") {
            let Some(end) = angle_end(&tokens, arguments) else {
                continue;
            };
            arguments = end + 1;
        }
        if tokens.get(arguments).map(String::as_str) != Some("(") {
            continue;
        }
        let Some(end) = closing(&tokens, arguments) else {
            continue;
        };
        if tokens.get(end + 1).map(String::as_str) != Some("-")
            || tokens.get(end + 2).map(String::as_str) != Some(">")
        {
            continue;
        }
        let start = end + 3;
        let (mut finish, mut generic) = (start, 0usize);
        while finish < tokens.len() {
            match tokens[finish].as_str() {
                "<" => generic += 1,
                ">" => generic = generic.saturating_sub(1),
                "{" | ";" | "where" if generic == 0 => break,
                "(" | "[" => match closing(&tokens, finish) {
                    Some(end) => finish = end,
                    None => break,
                },
                _ => {}
            }
            finish += 1;
        }
        let kinds = primitive_results(&tokens[start..finish], &error_aliases, &result_aliases);
        for category in kinds {
            if category == "io::Error" && source_wrapped_io(&tokens, finish) {
                continue;
            }
            found.push(PrimitiveSignature {
                function: tokens[index + 1].clone(),
                category: category.clone(),
                line: source[..located[index].1]
                    .bytes()
                    .filter(|byte| *byte == b'\n')
                    .count()
                    + 1,
                key: format!("{} => {category}", tokens[index..finish].join(" ")),
            });
        }
    }
    found
}

fn io_expression_located(tokens: &[String]) -> bool {
    let mut tokens = tokens;
    while tokens.first().map(String::as_str) == Some("(")
        && closing(tokens, 0) == Some(tokens.len() - 1)
    {
        tokens = &tokens[1..tokens.len() - 1];
    }
    let Some(first) = tokens.first().map(String::as_str) else {
        return false;
    };
    let last = tokens.last().map(String::as_str);
    if first == "return" {
        return io_expression_located(&tokens[1..]);
    }
    if last == Some("<located-io>") {
        return true;
    }
    if last == Some(")") {
        if let Some(opening) = (0..tokens.len()).find(|index| {
            tokens[*index] == "(" && closing(tokens, *index) == Some(tokens.len() - 1)
        }) {
            if opening > 0 && tokens[opening - 1] == "Ok" {
                return true;
            }
            if opening > 0 && tokens[opening - 1] == "Err" {
                return io_expression_located(&tokens[opening + 1..tokens.len() - 1]);
            }
            if opening > 1 && tokens[opening - 1] == "map_err" && tokens[opening - 2] == "." {
                let mut closure = &tokens[opening + 1..tokens.len() - 1];
                if closure.first().map(String::as_str) == Some("move") {
                    closure = &closure[1..];
                }
                if closure.first().map(String::as_str) == Some("|") {
                    if let Some(end) = closure[1..].iter().position(|word| word == "|") {
                        return io_expression_located(&closure[end + 2..]);
                    }
                }
            }
        }
    }
    if first == "{" && closing(tokens, 0) == Some(tokens.len() - 1) {
        return io_body_located(&tokens[1..tokens.len() - 1]);
    }
    if tokens.starts_with(&["loop".into(), "{".into()])
        && closing(tokens, 1) == Some(tokens.len() - 1)
    {
        // A loop without break supplies no uninspected terminal value. All
        // actual return/? exits are still checked on their own expressions.
        return !tokens.iter().any(|word| word == "break")
            && io_escapes_located(&tokens[2..tokens.len() - 1]);
    }
    if last == Some("}") && matches!(first, "if" | "match") {
        let Some(opening) = tokens.iter().position(|word| word == "{") else {
            return false;
        };
        let Some(end) = closing(tokens, opening) else {
            return false;
        };
        if first == "if" {
            if !io_body_located(&tokens[opening + 1..end])
                || tokens.get(end + 1).map(String::as_str) != Some("else")
            {
                return false;
            }
            return io_expression_located(&tokens[end + 2..]);
        }
        if end != tokens.len() - 1 {
            return false;
        }
        let arms = fields(&tokens[opening + 1..end]);
        if arms.is_empty() {
            return false;
        }
        for arm in arms {
            let Some(arrow) = arm.windows(2).position(|part| part == ["=", ">"]) else {
                return false;
            };
            if !io_expression_located(&arm[arrow + 2..]) {
                return false;
            }
        }
        return true;
    }
    false
}

fn io_escapes_located(tokens: &[String]) -> bool {
    for (index, value) in tokens.iter().enumerate() {
        if value == "?" && !io_expression_located(&tokens[..index]) {
            return false;
        }
        if value == "return" {
            let mut finish = index + 1;
            while finish < tokens.len() && !matches!(tokens[finish].as_str(), ";" | "}") {
                if matches!(tokens[finish].as_str(), "(" | "[" | "{") {
                    let Some(end) = closing(tokens, finish) else {
                        return false;
                    };
                    finish = end;
                }
                finish += 1;
            }
            if !io_expression_located(&tokens[index + 1..finish]) {
                return false;
            }
        }
    }
    true
}

fn io_body_located(tokens: &[String]) -> bool {
    if !io_escapes_located(tokens) {
        return false;
    }
    let (mut start, mut previous, mut index) = (0, 0, 0);
    while index < tokens.len() {
        let value = tokens[index].as_str();
        if value == ";" {
            previous = start;
            start = index + 1;
        } else if matches!(value, "(" | "[" | "{") {
            let Some(end) = closing(tokens, index) else {
                return false;
            };
            if value == "{"
                && end + 1 < tokens.len()
                && !matches!(tokens[end + 1].as_str(), "else" | "." | "?" | ";" | ",")
            {
                start = end + 1;
            }
            index = end;
        }
        index += 1;
    }
    if start == tokens.len() {
        return tokens.get(previous).map(String::as_str) == Some("return")
            && io_expression_located(&tokens[previous..tokens.len() - 1]);
    }
    io_expression_located(&tokens[start..])
}

fn flatten_io_sites(tokens: &[String]) -> Option<Vec<String>> {
    let (mut flat, mut index) = (Vec::new(), 0);
    while index < tokens.len() {
        let value = tokens[index].as_str();
        if value == "fn" {
            while index < tokens.len() && !matches!(tokens[index].as_str(), "{" | ";") {
                if matches!(tokens[index].as_str(), "(" | "[") {
                    index = closing(tokens, index)?;
                }
                index += 1;
            }
            if tokens.get(index).map(String::as_str) == Some("{") {
                index = closing(tokens, index)?;
            }
            index += 1;
            continue;
        }
        let opening =
            if value == "io_operation" && tokens.get(index + 1).map(String::as_str) == Some("!") {
                Some(index + 2)
            } else if value == "locate_io"
                && tokens.get(index + 1).map(String::as_str) == Some("(")
                && (index == 0 || tokens[index - 1] != ".")
            {
                Some(index + 1)
            } else {
                None
            };
        if let Some(opening) = opening {
            let end = closing(tokens, opening)?;
            let inner = flatten_io_sites(&tokens[opening + 1..end])?;
            if !io_escapes_located(&inner) {
                return None;
            }
            flat.push("<located-io>".into());
            index = end + 1;
            continue;
        }
        flat.push(tokens[index].clone());
        index += 1;
    }
    Some(flat)
}

/// A standard I/O ABI is covered only when each explicit exit, propagation
/// site and terminal expression proves its own source wrapper. A wrapper in a
/// different branch or a nested helper cannot bless a naked error path.
fn source_wrapped_io(tokens: &[String], finish: usize) -> bool {
    let mut opening = finish;
    while opening < tokens.len() && !matches!(tokens[opening].as_str(), "{" | ";") {
        if matches!(tokens[opening].as_str(), "(" | "[") {
            let Some(end) = closing(tokens, opening) else {
                return false;
            };
            opening = end;
        } else if tokens[opening] == "<" {
            let Some(end) = angle_end(tokens, opening) else {
                return false;
            };
            opening = end;
        }
        opening += 1;
    }
    if tokens.get(opening).map(String::as_str) != Some("{") {
        return false;
    }
    let Some(end) = closing(tokens, opening) else {
        return false;
    };
    flatten_io_sites(&tokens[opening + 1..end]).is_some_and(|flat| io_body_located(&flat))
}

fn alias_bounds(tokens: &[String], start: usize) -> (Option<usize>, usize) {
    let (mut equal, mut depth, mut index) = (None, 0usize, start);
    while index < tokens.len() {
        match tokens[index].as_str() {
            "(" | "[" | "{" => match closing(tokens, index) {
                Some(end) => index = end,
                None => return (equal, tokens.len()),
            },
            "<" => depth += 1,
            ">" if index == 0 || !matches!(tokens[index - 1].as_str(), "-" | "=") => {
                depth = depth.saturating_sub(1)
            }
            "=" if depth == 0 && equal.is_none() => equal = Some(index),
            ";" if depth == 0 => return (equal, index),
            _ => {}
        }
        index += 1;
    }
    (equal, tokens.len())
}

fn angle_end(tokens: &[String], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(start) {
        if token == "<" {
            depth += 1;
        }
        if token == ">"
            && !tokens
                .get(index.wrapping_sub(1))
                .is_some_and(|before| before == "-" || before == "=")
        {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn primitive_kind(
    tokens: &[String],
    aliases: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    let values = tokens.iter().map(String::as_str).collect::<Vec<_>>();
    if matches!(
        values.as_slice(),
        ["String"]
            | ["std", ":", ":", "string", ":", ":", "String"]
            | ["alloc", ":", ":", "string", ":", ":", "String"]
    ) {
        return Some("String".into());
    }
    if values == ["(", ")"] {
        return Some("()".into());
    }
    if matches!(values.as_slice(), ["&", "str"] | ["&", "'", _, "str"]) {
        return Some("&str".into());
    }
    if matches!(
        values.as_slice(),
        ["io", ":", ":", "Error"] | ["std", ":", ":", "io", ":", ":", "Error"]
    ) {
        return Some("io::Error".into());
    }
    if values.len() == 1 {
        return aliases.get(values[0]).cloned();
    }
    None
}

fn primitive_results(
    tokens: &[String],
    errors: &std::collections::BTreeMap<String, String>,
    aliases: &std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let name = tokens[index].as_str();
        if tokens.get(index + 1).map(String::as_str) == Some("<") {
            let Some(end) = angle_end(tokens, index + 1) else {
                break;
            };
            if name == "CodedError" {
                index = end + 1;
                continue;
            }
            if name == "Result" || aliases.contains_key(name) {
                let args = fields(&tokens[index + 2..end]);
                let io = index >= 3 && tokens[index - 3..index] == ["io", ":", ":"];
                if io {
                    found.push("io::Error".into());
                } else if args.len() == 2 {
                    if let Some(kind) = primitive_kind(args[1], errors) {
                        found.push(kind);
                    }
                } else if let Some(kinds) = aliases.get(name) {
                    found.extend(kinds.iter().cloned());
                }
                if let Some(success) = args.first() {
                    found.extend(primitive_results(success, errors, aliases));
                }
                index = end + 1;
                continue;
            }
        }
        index += 1;
    }
    found
}

const CAUSE_SOURCE: &str = "crates/trillion-runtime/src/refusal_cause/cause.rs";

/// The source the refusal contract judges: the library and the program.
pub const SOURCE_FOLDERS: [&str; 2] = ["crates/trillion-runtime/src", "hosts/trillion/src"];

fn source_folders(root: &Path) -> Vec<std::path::PathBuf> {
    SOURCE_FOLDERS.iter().map(|folder| root.join(folder)).collect()
}

pub fn inventory_primitive(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = source_folders(root);
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => pending.push(entry.path()),
                            Err(error) => found.push(format!(
                                "{}: cannot read source entry: {error}",
                                path.display()
                            )),
                        }
                    }
                }
                Err(error) => found.push(format!(
                    "{}: cannot read source directory: {error}",
                    path.display()
                )),
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(source) => found.extend(
                    primitive_source(&production_source(&relative, &source))
                        .into_iter()
                        .map(|item| {
                            format!(
                                "{relative}:{}: {} returns uncaused {}",
                                item.line, item.function, item.category
                            )
                        }),
                ),
                Err(error) => found.push(format!("{relative}: cannot read source: {error}")),
            }
        }
    }
    found.sort();
    found
}

/// The source-wide mandatory-cause check. The type and variant inventory comes
/// only from production source syntax, including Error/Caused implementations
/// and impl_caused markers. No current-type or condition allow-list is used.
pub fn inventory_unlocated(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = source_folders(root);
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => pending.push(entry.path()),
                            Err(error) => found.push(format!(
                                "{}: cannot read source entry: {error}",
                                path.display()
                            )),
                        }
                    }
                }
                Err(error) => found.push(format!(
                    "{}: cannot read source directory: {error}",
                    path.display()
                )),
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(source) => found.extend(inventory_source(&relative, &source)),
                Err(error) => found.push(format!("{relative}: cannot read source: {error}")),
            }
        }
    }
    found.sort();
    found
}

/// Every conventional error/refusal type, Error implementation or Error derive,
/// including new declarations with names no existing owner has listed.
pub fn inventory_source(path: &str, source: &str) -> Vec<String> {
    inventory_errors(path, source, false)
}

/// Broad mixed-case discovery is a review instrument: a serialized data node
/// or a state marker called Error/Failed is not itself a program refusal.
pub fn inventory_mixed_source(path: &str, source: &str) -> Vec<String> {
    inventory_errors(path, source, true)
}

/// A Result's error slot declares an error role even when its local type has
/// no conventional name or Error implementation. Its success slot does not.
fn result_error_types(tokens: &[String]) -> std::collections::BTreeSet<String> {
    let mut aliases = std::collections::BTreeMap::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if tokens[index] == "type" {
            let (equal, end) = alias_bounds(tokens, index + 2);
            if let Some(equal) = equal {
                aliases.insert(tokens[index + 1].clone(), tokens[equal + 1..end].to_vec());
            }
        }
    }
    let nominal = |ty: &[String]| {
        let end = ty.iter().position(|word| word == "<").unwrap_or(ty.len());
        ty[..end]
            .iter()
            .rev()
            .find(|word| {
                word.as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
            .cloned()
    };
    let mut found = std::collections::BTreeSet::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if tokens[index] != "Result" || tokens[index + 1] != "<" {
            continue;
        }
        let Some(end) = angle_end(tokens, index + 1) else {
            continue;
        };
        let args = fields(&tokens[index + 2..end]);
        if args.len() != 2 {
            continue;
        }
        let mut name = nominal(args[1]);
        let mut seen = std::collections::BTreeSet::new();
        while let Some(current) = name {
            if !seen.insert(current.clone()) {
                break;
            }
            found.insert(current.clone());
            name = aliases.get(&current).and_then(|ty| nominal(ty));
        }
    }
    found
}

/// Type erasure through std::error::Error must retain a program-owned Cause.
/// Discover the local types from their fields, never from a maintained list.
fn error_trait_names(tokens: &[String]) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::from(["Error".to_owned()]);
    for index in 0..tokens.len() {
        if tokens[index] != "use" {
            continue;
        }
        let end = tokens[index + 1..]
            .iter()
            .position(|word| word == ";")
            .map(|at| index + 1 + at)
            .unwrap_or(tokens.len());
        let values = &tokens[index + 1..end];
        if !values.iter().any(|word| word == "std") || !values.iter().any(|word| word == "error") {
            continue;
        }
        for part in values.windows(3) {
            if part[..2] == ["Error", "as"] {
                names.insert(part[2].clone());
            }
        }
    }
    names
}

pub fn error_source_inventory_source(path: &str, source: &str) -> Vec<String> {
    let production = production_source(path, source);
    let tokens = tokens(&production);
    let traits = error_trait_names(&tokens);
    let mut caused = std::collections::BTreeSet::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if !matches!(tokens[index].as_str(), "enum" | "struct") {
            continue;
        }
        let mut body = index + 2;
        let mut generics = 0usize;
        while body < tokens.len() {
            match tokens[body].as_str() {
                "<" => generics += 1,
                ">" => generics = generics.saturating_sub(1),
                "{" | "(" | ";" if generics == 0 => break,
                _ => {}
            }
            body += 1;
        }
        let Some(end) = closing(&tokens, body) else {
            continue;
        };
        let contents = &tokens[body + 1..end];
        let carries = if tokens[index] == "enum" {
            fields(contents).iter().any(|variant| {
                let variant = without_attributes(variant);
                let Some(end) = closing(variant, 1) else {
                    return false;
                };
                match variant.get(1).map(String::as_str) {
                    Some("(") => fields(&variant[2..end])
                        .iter()
                        .any(|field| cause_type(field)),
                    Some("{") => has_cause(&variant[2..end]),
                    _ => false,
                }
            })
        } else if tokens[body] == "{" {
            has_cause(contents)
        } else {
            fields(contents).iter().any(|field| cause_type(field))
        };
        if carries {
            caused.insert(tokens[index + 1].clone());
        }
    }
    let mut found = Vec::new();
    for index in 0..tokens.len() {
        if tokens[index] != "impl" {
            continue;
        }
        let mut opening = index + 1;
        while opening < tokens.len() && !matches!(tokens[opening].as_str(), "{" | ";") {
            opening += 1;
        }
        if tokens.get(opening).map(String::as_str) != Some("{") {
            continue;
        }
        let header = &tokens[index + 1..opening];
        let Some(at) = header.iter().position(|word| word == "for") else {
            continue;
        };
        if at == 0 || !traits.contains(&header[at - 1]) {
            continue;
        }
        let owner = &header[at + 1..];
        let stop = owner
            .iter()
            .position(|word| matches!(word.as_str(), "<" | "where"))
            .unwrap_or(owner.len());
        let Some(name) = owner[..stop].iter().rev().find(|word| word.as_str() != ":") else {
            continue;
        };
        if !caused.contains(name) || (path == CAUSE_SOURCE && name == "Cause") {
            continue;
        }
        let Some(end) = closing(&tokens, opening) else {
            continue;
        };
        let body = &tokens[opening + 1..end];
        let mut preserves = false;
        for method in 0..body.len().saturating_sub(1) {
            if body[method..method + 2] != ["fn", "source"] {
                continue;
            }
            let mut begin = method + 2;
            while begin < body.len() && !matches!(body[begin].as_str(), "{" | ";") {
                begin += 1;
            }
            if body.get(begin).map(String::as_str) != Some("{") {
                continue;
            }
            let Some(finish) = closing(body, begin) else {
                continue;
            };
            let values = &body[begin + 1..finish];
            let some = values.windows(2).any(|part| part == ["Some", "("]);
            let chain = values
                .windows(3)
                .any(|part| matches!(part[0].as_str(), "." | ":") && part[1..] == ["source", "("]);
            preserves = !values.iter().any(|word| word == "None") && (some || chain);
            break;
        }
        if !preserves {
            found.push(format!("{path}: {name}'s std::error::Error implementation drops its stored Cause; source() must retain it"));
        }
    }
    found
}

pub fn boxed_literal_source(path: &str, source: &str) -> Vec<String> {
    let production = production_source(path, source);
    let tokens = tokens(&production);
    let traits = error_trait_names(&tokens);
    let mut found = Vec::new();
    for index in 0..tokens.len().saturating_sub(2) {
        if tokens[index] != "fn" {
            continue;
        }
        let mut arguments = index + 2;
        if tokens[arguments] == "<" {
            let Some(end) = angle_end(&tokens, arguments) else {
                continue;
            };
            arguments = end + 1;
        }
        if tokens.get(arguments).map(String::as_str) != Some("(") {
            continue;
        }
        let Some(end) = closing(&tokens, arguments) else {
            continue;
        };
        let signature = end + 1;
        if tokens.get(signature..signature + 2) != Some(&["-".into(), ">".into()]) {
            continue;
        }
        let mut opening = signature + 2;
        while opening < tokens.len() && !matches!(tokens[opening].as_str(), "{" | ";") {
            opening += 1;
        }
        if tokens.get(opening).map(String::as_str) != Some("{") {
            continue;
        }
        let mut boxed = false;
        for at in signature + 2..opening.saturating_sub(1) {
            if tokens[at..at + 2] != ["Result", "<"] {
                continue;
            }
            let Some(end) = angle_end(&tokens, at + 1) else {
                continue;
            };
            let args = fields(&tokens[at + 2..end]);
            if args.len() == 2 {
                boxed |= ["Box", "dyn"]
                    .iter()
                    .all(|word| args[1].iter().any(|value| value.as_str() == *word))
                    && args[1].iter().any(|word| traits.contains(word));
            }
        }
        if !boxed {
            continue;
        }
        let Some(end) = closing(&tokens, opening) else {
            continue;
        };
        for at in opening + 1..end.saturating_sub(7) {
            if tokens[at..at + 8] == ["Err", "(", "<literal>", ".", "into", "(", ")", ")"] {
                found.push(format!("{path}: literal Err.into erases its construction Cause through Box<dyn Error>; use CodedError"));
            }
        }
    }
    found
}

fn inventory_errors(path: &str, source: &str, include_mixed: bool) -> Vec<String> {
    let production = production_source(path, source);
    let source = production.as_str();
    let tokens = tokens(source);
    let result_errors = result_error_types(&tokens);
    let error_traits = error_trait_names(&tokens);
    let mut implemented = std::collections::BTreeSet::new();
    for index in 0..tokens.len() {
        if tokens[index] != "impl" {
            continue;
        }
        let header = &tokens[index + 1..];
        let end = header
            .iter()
            .position(|word| word == "{" || word == ";")
            .unwrap_or(header.len());
        let header = &header[..end];
        for item in header.windows(3) {
            if (error_traits.contains(&item[0]) || item[0] == "Caused") && item[1] == "for" {
                implemented.insert(item[2].as_str());
            }
        }
    }
    for index in 0..tokens.len().saturating_sub(3) {
        if tokens[index] == "impl_caused" && tokens[index + 1] == "!" {
            if let Some(end) = closing(&tokens, index + 2) {
                let argument = &tokens[index + 3..end];
                let end = argument
                    .iter()
                    .position(|word| word == "<")
                    .unwrap_or(argument.len());
                if let Some(name) = argument[..end]
                    .iter()
                    .rev()
                    .find(|word| word.as_str() != ":")
                {
                    implemented.insert(name.as_str());
                }
            }
        }
    }
    let mut found = Vec::new();
    let mut scope_depth = 0usize;
    for index in 0..tokens.len().saturating_sub(2) {
        match tokens[index].as_str() {
            "{" => scope_depth += 1,
            "}" => scope_depth = scope_depth.saturating_sub(1),
            _ => {}
        }
        let (kind, name) = (tokens[index].as_str(), tokens[index + 1].as_str());
        if !matches!(kind, "enum" | "struct") {
            continue;
        }
        // Cause is the guarded coordinate primitive used as a source-only
        // marker in standard Error chains. An origin cannot recursively need
        // another origin. Its compiler-only constructors are checked below;
        // the same name anywhere else remains an ordinary checked error type.
        if path == CAUSE_SOURCE && scope_depth == 0 && matches!(kind, "struct") && name == "Cause" {
            continue;
        }
        let conventional = ["Error", "Failure", "Refusal", "Refused"]
            .iter()
            .any(|part| name.ends_with(part));
        let error_type = conventional
            || implemented.contains(name)
            || result_errors.contains(name)
            || derives_error(&tokens, index);
        let wire_reply = ["Reply", "Answer", "Response"]
            .iter()
            .any(|suffix| name.ends_with(suffix));
        if !error_type && (kind == "struct" || (!include_mixed && !wire_reply)) {
            continue;
        }
        let mut body = index + 2;
        let mut generics = 0usize;
        while body < tokens.len() {
            match tokens[body].as_str() {
                "<" => generics += 1,
                ">" => generics = generics.saturating_sub(1),
                "{" | "(" | ";" if generics == 0 => break,
                _ => {}
            }
            body += 1;
        }
        let Some(open) = tokens.get(body) else {
            found.push(format!("{path}: incomplete {kind} {name}"));
            continue;
        };
        if open == ";" {
            found.push(format!(
                "{path}: {name} must carry a mandatory construction Cause"
            ));
            continue;
        }
        let Some(end) = closing(&tokens, body) else {
            found.push(format!("{path}: unclosed {kind} {name}"));
            continue;
        };
        let contents = &tokens[body + 1..end];
        if kind == "struct" {
            let carries = if open == "{" {
                named_cause(contents, "Cause") || named_cause(contents, "ReportedCause")
            } else {
                fields(contents)
                    .iter()
                    .any(|field| cause_type(field) || named_cause_type(field, "ReportedCause"))
            };
            if !carries {
                found.push(format!(
                    "{path}: {name} must carry a mandatory construction Cause"
                ));
            }
            continue;
        }
        for variant in fields(contents) {
            let variant = without_attributes(variant);
            let Some(variant_name) = variant.first() else {
                continue;
            };
            if !error_type
                && !matches!(
                    variant_name.as_str(),
                    "Refused"
                        | "Denied"
                        | "Rejected"
                        | "OutcomeUnknown"
                        | "Failed"
                        | "Failure"
                        | "Error"
                )
            {
                continue;
            }
            let carries = match variant.get(1).map(String::as_str) {
                Some("(") => closing(variant, 1).is_some_and(|end| {
                    fields(&variant[2..end])
                        .iter()
                        .any(|field| cause_type(field))
                }),
                Some("{") => closing(variant, 1).is_some_and(|end| has_cause(&variant[2..end])),
                _ => false,
            };
            if !carries {
                found.push(format!(
                    "{path}: {name}::{variant_name} must carry a mandatory construction Cause"
                ));
            }
        }
    }
    found.extend(error_source_inventory_source(path, source));
    found
}

fn derives_error(tokens: &[String], mut index: usize) -> bool {
    if index == 0 {
        return false;
    }
    index -= 1;
    if tokens[index] == ")" {
        while index > 0 && tokens[index] != "(" {
            index -= 1;
        }
        if index > 0 && tokens[index - 1] == "pub" {
            index -= 1;
        }
    }
    if tokens[index] == "pub" {
        if index == 0 {
            return false;
        }
        index -= 1;
    }
    while tokens[index] == "]" {
        let (end, mut depth) = (index, 1usize);
        while index > 0 && depth > 0 {
            index -= 1;
            match tokens[index].as_str() {
                "]" => depth += 1,
                "[" => depth -= 1,
                _ => {}
            }
        }
        let attribute = &tokens[index..end];
        if attribute.iter().any(|word| word == "derive")
            && attribute.iter().any(|word| word == "Error")
        {
            return true;
        }
        if index < 2 || tokens[index - 1] != "#" {
            break;
        }
        index -= 2;
    }
    false
}

pub fn check_tree(root: &Path) -> Vec<String> {
    let mut found = inventory_unlocated(root);
    let words = refusal_words(root);
    found.extend(words.found.iter().cloned());
    let mut pending = source_folders(root);
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => pending.push(entry.path()),
                            Err(error) => found.push(format!(
                                "{}: cannot read source entry: {error}",
                                path.display()
                            )),
                        }
                    }
                }
                Err(error) => found.push(format!(
                    "{}: cannot read source directory: {error}",
                    path.display()
                )),
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(source) => {
                    found.extend(check_site_calls(&relative, &source));
                    found.extend(check_fact_sites(&relative, &source, &words));
                }
                Err(error) => found.push(format!("{relative}: cannot read source: {error}")),
            }
        }
    }
    found
}

/// The refusal words file: where each gated refusal code's answer words and declared fact names live (a refusal owner's
/// codes are its `fn code` arms).
const REFUSAL_WORDS: &str = "crates/trillion-runtime/src/refusal_cause/words.json";

/// What the words file and the gated owners' `code` arms say: which code each gated variant answers (`Owner::Variant`), the
/// fact names each code declares, and every way the two disagree.
#[derive(Debug, Default)]
pub struct RefusalWords {
    /// `Owner::Variant` -> the refusal code that variant answers.
    pub codes: std::collections::BTreeMap<String, String>,
    /// Refusal code -> the fact names a `facts!` site of that code may fill.
    pub facts: std::collections::BTreeMap<String, Vec<String>>,
    /// Each disagreement, as the sentence the build refuses with.
    pub found: Vec<String>,
}

/// Read the words file and each gated owner's source under `root`, and compare them (`refusal_words_from`).
pub fn refusal_words(root: &Path) -> RefusalWords {
    let text = match fs::read_to_string(root.join(REFUSAL_WORDS)) {
        Ok(text) => text,
        Err(error) => return RefusalWords { found: vec![format!("{REFUSAL_WORDS}: cannot read refusal words: {error}")], ..RefusalWords::default() },
    };
    refusal_words_from(
        &text,
        &|file| fs::read_to_string(root.join(file)).ok(),
        &|name| const_text(root, name),
    )
}

/// The comparison itself. `source_of` reads a repository file; `const_of` finds the text of a `const NAME: &str = "..."`
/// anywhere in the source (a code written as a constant path). Every code of every gated owner (or of its named variants)
/// must have a `words` key, and every key must be a code some gated owner answers.
pub fn refusal_words_from(words: &str, source_of: &dyn Fn(&str) -> Option<String>, const_of: &dyn Fn(&str) -> Option<String>) -> RefusalWords {
    let mut result = RefusalWords::default();
    let Ok(words) = serde_json::from_str::<serde_json::Value>(words) else {
        result.found.push(format!("{REFUSAL_WORDS}: not JSON"));
        return result;
    };
    let (Some(keys), Some(gated)) = (words["codes"].as_object(), words["gated"].as_array()) else {
        result.found.push(format!("{REFUSAL_WORDS}: needs `codes` (code -> words) and `gated` (the refusal owners)"));
        return result;
    };
    for (code, entry) in keys {
        if entry["words"].as_str().is_none_or(|text| text.trim().is_empty()) {
            result.found.push(format!("{REFUSAL_WORDS}: code {code} has no words"));
        }
        let names = entry["facts"].as_array().map(|names| names.iter().filter_map(|name| name.as_str().map(str::to_owned)).collect()).unwrap_or_default();
        result.facts.insert(code.clone(), names);
    }
    let mut answered = std::collections::BTreeSet::new();
    for owner in gated {
        let (Some(file), Some(name)) = (owner["file"].as_str(), owner["owner"].as_str()) else {
            result.found.push(format!("{REFUSAL_WORDS}: a gated owner needs `file` and `owner`"));
            continue;
        };
        let Some(source) = source_of(file) else {
            result.found.push(format!("{file}: cannot read gated refusal owner {name}"));
            continue;
        };
        let named: Option<Vec<&str>> = owner["variants"].as_array().map(|variants| variants.iter().filter_map(|variant| variant.as_str()).collect());
        let arms = match code_arms(&source, name, const_of) {
            Ok(arms) => arms,
            Err(why) => {
                result.found.push(format!("{file}: {name}: {why}"));
                continue;
            }
        };
        for variant in named.iter().flatten() {
            if !arms.iter().any(|(arm, _)| arm == variant) {
                result.found.push(format!("{file}: {name}::{variant} has no `code` arm"));
            }
        }
        for (variant, code) in arms {
            if named.as_ref().is_some_and(|named| !named.contains(&variant.as_str())) {
                continue;
            }
            answered.insert(code.clone());
            if !keys.contains_key(&code) {
                result.found.push(format!("{file}: {name}::{variant} answers code {code}, which has no words key in {REFUSAL_WORDS}"));
            }
            result.codes.insert(format!("{name}::{variant}"), code);
        }
    }
    for code in keys.keys().filter(|code| !answered.contains(*code)) {
        result.found.push(format!("{REFUSAL_WORDS}: key {code} is answered by no gated refusal"));
    }
    result
}

/// Each `Self::Variant ... => code` arm of `impl <owner> { fn code(..) { match self { .. } } }`, with the code as a string
/// literal or a `const NAME: &str` path. An arm that returns a bound name (`Self::Detailed { code, .. } => code`) carries the
/// code of another variant and has none of its own.
fn code_arms(source: &str, owner: &str, const_of: &dyn Fn(&str) -> Option<String>) -> Result<Vec<(String, String)>, String> {
    let located = located_tokens(source);
    let tokens: Vec<String> = located.iter().map(|(word, _)| word.clone()).collect();
    let mut arms = Vec::new();
    let mut seen_owner = false;
    for at in 0..tokens.len().saturating_sub(2) {
        if tokens[at] != "impl" || tokens[at + 1] != owner || tokens[at + 2] != "{" {
            continue;
        }
        seen_owner = true;
        let Some(end) = closing(&tokens, at + 2) else { return Err("unclosed impl".to_owned()) };
        let Some(function) = (at + 3..end).find(|&index| tokens[index] == "fn" && tokens.get(index + 1).is_some_and(|name| name == "code")) else { continue };
        let Some(open) = (function..end).find(|&index| tokens[index] == "{") else { return Err("fn code has no body".to_owned()) };
        let Some(close) = closing(&tokens, open) else { return Err("unclosed fn code".to_owned()) };
        let Some(matching) = (open..close).find(|&index| tokens[index] == "match" && tokens.get(index + 1).is_some_and(|word| word == "self") && tokens.get(index + 2).is_some_and(|word| word == "{")) else {
            return Err("fn code is not one `match self`".to_owned());
        };
        let Some(finish) = closing(&tokens, matching + 2) else { return Err("unclosed match".to_owned()) };
        for arm in fields(&tokens[matching + 3..finish]) {
            let first = (arm.as_ptr() as usize - tokens.as_ptr() as usize) / std::mem::size_of::<String>();
            if arm.len() < 4 || arm[0] != "Self" || arm[1] != ":" || arm[2] != ":" {
                return Err("an arm of fn code does not start with Self::Variant".to_owned());
            }
            let variant = arm[3].clone();
            let Some(arrow) = arm.windows(2).position(|pair| pair[0] == "=" && pair[1] == ">") else {
                return Err(format!("the arm of {variant} has no `=>`"));
            };
            let value = &arm[arrow + 2..];
            if value.len() == 1 && value[0] == "<literal>" {
                let Some(code) = literal_text(source, located[first + arrow + 2].1) else { return Err(format!("the code of {variant} is not a plain string")) };
                arms.push((variant, code));
            } else if value.len() == 1 && value[0].chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                continue;
            } else if let Some(name) = value.last().filter(|name| !name.is_empty() && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')) {
                let Some(code) = const_of(name) else { return Err(format!("the code of {variant} is the constant {name}, which is not a `const {name}: &str = \"..\"`")) };
                arms.push((variant, code));
            } else {
                return Err(format!("the code of {variant} is neither a string, a constant nor a carried code"));
            }
        }
    }
    if !seen_owner {
        return Err("no `impl` of it with a `fn code`".to_owned());
    }
    Ok(arms)
}

/// The text of the plain string literal that starts at byte `start` of `source` (no escapes).
fn literal_text(source: &str, start: usize) -> Option<String> {
    let rest = source.get(start..)?.strip_prefix('"')?;
    let end = rest.find('"')?;
    let text = &rest[..end];
    (!text.contains('\\')).then(|| text.to_owned())
}

/// The text of `const NAME: &str = "..";` in the source under `root`, wherever it is declared.
fn const_text(root: &Path, name: &str) -> Option<String> {
    let needle = format!("const {name}: &str = \"");
    let mut pending = source_folders(root);
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(fs::read_dir(&path).ok()?.flatten().map(|entry| entry.path()));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).ok()?;
            if let Some(at) = source.find(&needle) {
                return literal_text(&source, at + needle.len() - 1);
            }
        }
    }
    None
}

/// A `facts!(Owner::Variant; name = value, ..)` site of production source may fill only the names its variant's code
/// declares in the words file; a variant that answers no gated code has none. The type that holds facts (`Facts`) is built
/// only by that macro, so this is every site that fills one.
pub fn check_fact_sites(path: &str, source: &str, words: &RefusalWords) -> Vec<String> {
    if !source.contains("facts") || path == CAUSE_SOURCE {
        return Vec::new();
    }
    let production = production_source(path, source);
    let tokens = tokens(&production);
    let mut found = Vec::new();
    for at in 0..tokens.len().saturating_sub(2) {
        if tokens[at] != "facts" || tokens[at + 1] != "!" || tokens[at + 2] != "(" {
            continue;
        }
        let Some(end) = closing(&tokens, at + 2) else {
            found.push(format!("{path}: unclosed facts! site"));
            continue;
        };
        let body = &tokens[at + 3..end];
        let Some(split) = body.iter().position(|word| word == ";") else {
            found.push(format!("{path}: facts! must name its refusal first: facts!(Owner::Variant; name = value)"));
            continue;
        };
        let named: Vec<&String> = body[..split].iter().filter(|word| *word != ":").collect();
        let [.., owner, variant] = named.as_slice() else {
            found.push(format!("{path}: facts! names no refusal variant before its `;`"));
            continue;
        };
        let key = format!("{owner}::{variant}");
        let Some(code) = words.codes.get(&key) else {
            found.push(format!("{path}: facts! of {key}, which answers no code of {REFUSAL_WORDS}"));
            continue;
        };
        let declared = words.facts.get(code).map(Vec::as_slice).unwrap_or_default();
        for field in fields(&body[split + 1..]) {
            match (field.first(), field.get(1)) {
                (Some(name), Some(equals)) if equals == "=" => {
                    if !declared.iter().any(|known| known == name) {
                        found.push(format!("{path}: facts! of {key} fills {name}, which code {code} does not declare in {REFUSAL_WORDS} (declared: {})", declared.join(", ")));
                    }
                }
                _ => found.push(format!("{path}: facts! of {key} needs `name = value` fields")),
            }
        }
    }
    found
}

/// A whole `Cause` (or a cause-carrying variant built by `cause!`) compared with `==` or `!=` also compares its
/// construction site, so a freshly built one is never equal. Control flow matches the variant instead.
fn compares_fresh_cause(source: &str) -> bool {
    for operator in ["==", "!="] {
        for (at, _) in source.match_indices(operator) {
            let mut rest = source[at + 2..].trim_start();
            while let Some(position) = rest.find("::") {
                let segment = &rest[..position];
                if segment.is_empty() || !segment.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    break;
                }
                rest = &rest[position + 2..];
            }
            if rest.starts_with("cause!(") || rest.starts_with("carry_cause!(") {
                return true;
            }
        }
    }
    false
}

/// Only the macro owner can build a site; callers cannot pass runtime values as
/// metadata. Match the reserved method through type aliases as well.
pub fn check_site_calls(path: &str, source: &str) -> Vec<String> {
    if path == CAUSE_SOURCE {
        return Vec::new();
    }
    let mut found = boxed_literal_source(path, source);
    if compares_fresh_cause(&production_source(path, source)) {
        found.push(format!("{path}: compares a whole cause, site included, with a freshly built one; match its variant instead"));
    }
    if tokens(source).iter().any(|token| {
        matches!(
            token.as_str(),
            "__site" | "__caller" | "__from_site" | "__refusal_site"
        )
    }) {
        found.push(format!(
            "{path}: Cause site constructors are private to the cause macro owner; use cause!"
        ));
    }
    let production = production_source(path, source);
    let tokens = tokens(&production);
    if tokens
        .windows(3)
        .any(|part| part == ["from_wire", "(", "<literal>"])
    {
        found.push(format!(
            "{path}: decoded causes must come from received data, never a fabricated literal source identity"
        ));
    }
    if tokens
        .windows(3)
        .any(|part| part == [".", "raw_os_error", "("])
    {
        found.push(format!(
            "{path}: use refusal_cause::raw_os_error so retry decisions retain the original errno"
        ));
    }
    if tokens.windows(2).any(|part| part == ["fn", "locate_io"])
        || tokens
            .windows(3)
            .any(|part| part == ["macro_rules", "!", "io_operation"])
    {
        found.push(format!(
            "{path}: the source-wrapping I/O primitive belongs in crates/trillion-runtime/src/refusal_cause/cause.rs"
        ));
    }
    found
}

fn cause_type(field: &[String]) -> bool {
    named_cause_type(field, "Cause") || named_cause_type(field, "ReportedCause")
}

fn named_cause_type(field: &[String], expected: &str) -> bool {
    let mut field = without_attributes(field);
    if field.first().is_some_and(|word| word == "pub") {
        field = &field[1..];
        if field.first().is_some_and(|word| word == "(") {
            let Some(end) = closing(field, 0) else {
                return false;
            };
            field = &field[end + 1..];
        }
    }
    let values = field.iter().map(String::as_str).collect::<Vec<_>>();
    if values.last().copied() != Some(expected) || values.len() % 3 != 1 {
        return false;
    }
    values.iter().enumerate().all(|(index, word)| {
        if index % 3 == 0 {
            !word.is_empty()
                && word.bytes().enumerate().all(|(at, byte)| {
                    byte == b'_' || byte.is_ascii_alphabetic() || (at > 0 && byte.is_ascii_digit())
                })
        } else {
            *word == ":"
        }
    })
}

fn has_cause(body: &[String]) -> bool {
    named_cause(body, "Cause") || named_cause(body, "ReportedCause")
}

fn named_cause(body: &[String], expected: &str) -> bool {
    fields(body).iter().any(|field| {
        let mut field = without_attributes(field);
        if field.first().is_some_and(|word| word == "pub") {
            field = &field[1..];
            if field.first().is_some_and(|word| word == "(") {
                let Some(end) = closing(field, 0) else {
                    return false;
                };
                field = &field[end + 1..];
            }
        }
        field.first().is_some_and(|word| word == "cause")
            && field.get(1).is_some_and(|word| word == ":")
            && named_cause_type(&field[2..], expected)
    })
}

fn without_attributes(mut tokens: &[String]) -> &[String] {
    while tokens.first().is_some_and(|word| word == "#") {
        let Some(end) = closing(tokens, 1) else {
            return &[];
        };
        tokens = &tokens[end + 1..];
    }
    tokens
}

fn closing(tokens: &[String], start: usize) -> Option<usize> {
    let expected = match tokens.get(start)?.as_str() {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => return None,
    };
    let mut index = start + 1;
    while let Some(token) = tokens.get(index) {
        if token == expected {
            return Some(index);
        }
        if matches!(token.as_str(), "(" | "[" | "{") {
            index = closing(tokens, index)?;
        }
        index += 1;
    }
    None
}

fn fields(tokens: &[String]) -> Vec<&[String]> {
    let mut result = Vec::new();
    let (mut start, mut index, mut generics) = (0, 0, 0usize);
    while let Some(token) = tokens.get(index) {
        match token.as_str() {
            "(" | "[" | "{" => match closing(tokens, index) {
                Some(end) => index = end,
                None => break,
            },
            "<" => generics += 1,
            ">" => generics = generics.saturating_sub(1),
            "," if generics == 0 => {
                result.push(&tokens[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if start < tokens.len() {
        result.push(&tokens[start..]);
    }
    result
}

// Comments, quoted strings, raw strings and character literals are single
// opaque tokens. Braces or declarations in them cannot satisfy the contract.
fn tokens(source: &str) -> Vec<String> {
    located_tokens(source)
        .into_iter()
        .map(|(word, _)| word)
        .collect()
}

fn located_tokens(source: &str) -> Vec<(String, usize)> {
    let bytes = source.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        match bytes[index] {
            byte if byte.is_ascii_whitespace() => {
                index += 1;
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                let mut depth = 1;
                while index < bytes.len() && depth != 0 {
                    if bytes[index..].starts_with(b"/*") {
                        depth += 1;
                        index += 2;
                    } else if bytes[index..].starts_with(b"*/") {
                        depth -= 1;
                        index += 2;
                    } else {
                        index += 1;
                    }
                }
                continue;
            }
            b'r' if bytes
                .get(index + 1)
                .is_some_and(|byte| *byte == b'#' || *byte == b'"') =>
            {
                let mut quote = index + 1;
                while bytes.get(quote) == Some(&b'#') {
                    quote += 1;
                }
                if bytes.get(quote) == Some(&b'"') {
                    let tail = format!("\"{}", "#".repeat(quote - index - 1));
                    index = source[quote + 1..]
                        .find(&tail)
                        .map(|at| quote + 1 + at + tail.len())
                        .unwrap_or(bytes.len());
                    result.push(("<literal>".to_owned(), start));
                    continue;
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == b'\\' {
                        index = (index + 2).min(bytes.len());
                    } else if bytes[index] == b'"' {
                        index += 1;
                        break;
                    } else {
                        index += 1;
                    }
                }
                result.push(("<literal>".to_owned(), start));
                continue;
            }
            b'\''
                if bytes.get(index + 2) == Some(&b'\'') || bytes.get(index + 1) == Some(&b'\\') =>
            {
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == b'\\' {
                        index = (index + 2).min(bytes.len());
                    } else if bytes[index] == b'\'' {
                        index += 1;
                        break;
                    } else {
                        index += 1;
                    }
                }
                result.push(("<literal>".to_owned(), start));
                continue;
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                {
                    index += 1;
                }
            }
            _ => index += 1,
        }
        result.push((
            String::from_utf8_lossy(&bytes[start..index]).into_owned(),
            start,
        ));
    }
    result
}
