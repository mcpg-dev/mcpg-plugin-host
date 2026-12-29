//! The text copy of a structured tool result.
//!
//! A backend's JSON answer is in a `CallToolResult` twice: as
//! `structuredContent` and as the text of a content block. A plugin that
//! rewrites `structuredContent` alone gets its value written to the text too,
//! so a client reads the same answer in both places.

use serde_json::Value;

/// The gateway ends the text of a cut backend reply with this. The JSON in
/// front of it can still be complete.
pub const TRUNCATED_MARK: &str = "\n[response truncated]";

/// Make the text blocks of `after` agree with its `structuredContent`, where
/// the plugin changed `structuredContent` and `before` held a copy of it as
/// text. A plugin that removed `structuredContent` loses the copies too.
///
/// A copy is the text of the value, of the `result` that wraps a value which
/// is no object, or of one item of a list. Python servers write the last two.
///
/// Returns whether `after` still holds JSON text that is not its
/// `structuredContent`: a block that never was a copy, or one that the plugin
/// wrote itself.
#[must_use]
pub(crate) fn follow_structured_content(before: &Value, after: &mut Value) -> bool {
    let Some(old) = structured_content(before) else {
        return false;
    };
    let new = structured_content(after).cloned();
    if new.as_ref() == Some(old) {
        return false;
    }
    let old_blocks = before
        .get("content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let Some(blocks) = after.get_mut("content").and_then(Value::as_array_mut) else {
        return false;
    };
    // The plugin wrote every other text itself.
    let kept = |text: &str| old_blocks.iter().any(|block| text_of(block) == Some(text));

    let Some(new) = new else {
        let items = items(old);
        blocks.retain(|block| {
            text_of(block).is_none_or(|text| {
                !(kept(text)
                    && (is_copy(text, old)
                        || wrapped(old).is_some_and(|value| is_copy(text, value))
                        || is_item(text, &items)))
            })
        });
        return blocks.iter().filter_map(text_of).any(is_json_container);
    };

    let answer = wrapped(&new).unwrap_or(&new);
    for block in blocks.iter_mut() {
        let Some(text) = text_of(block).filter(|text| kept(text)) else {
            continue;
        };
        let value = if is_copy(text, old) {
            &new
        } else if wrapped(old).is_some_and(|value| is_copy(text, value)) {
            answer
        } else {
            continue;
        };
        let mark = if text.ends_with(TRUNCATED_MARK) {
            TRUNCATED_MARK
        } else {
            ""
        };
        block["text"] = Value::String(as_text(value) + mark);
    }
    follow_items(old_blocks, blocks, &items(old), &new);

    let new_items = items(&new);
    blocks.iter().filter_map(text_of).any(|text| {
        is_json_container(text)
            && !is_copy(text, &new)
            && !is_copy(text, answer)
            && !is_item(text, &new_items)
    })
}

/// The part of [`follow_structured_content`] for a list with one block for
/// each item. The new items take the places of the old ones. When there is no
/// place for each, one block with the whole answer replaces them all.
fn follow_items(old_blocks: &[Value], blocks: &mut Vec<Value>, old: &[&Value], new: &Value) {
    let new_items = items(new);
    let stale = |blocks: &[Value], places: &[usize]| {
        blocks.iter().enumerate().any(|(at, block)| {
            !places.contains(&at) && text_of(block).is_some_and(|text| is_item(text, old))
        })
    };
    if item_places(blocks, &new_items).is_some_and(|places| !stale(blocks, &places)) {
        return;
    }
    let is_old = |block: &Value| {
        text_of(block).is_some_and(|text| {
            is_item(text, old) && old_blocks.iter().any(|old| text_of(old) == Some(text))
        })
    };
    if old.len() == new_items.len()
        && old_blocks.len() == blocks.len()
        && let Some(places) = item_places(old_blocks, old)
    {
        for (at, item) in places.into_iter().zip(&new_items) {
            if text_of(&blocks[at]) == text_of(&old_blocks[at]) {
                blocks[at]["text"] = Value::String(as_text(item));
            }
        }
        // A copy of an item in a block that is not the place of that item.
        blocks.retain(|block| {
            !is_old(block) || text_of(block).is_some_and(|text| is_item(text, &new_items))
        });
        return;
    }
    let Some(first) = blocks.iter().position(is_old) else {
        return;
    };
    let answer = wrapped(new).unwrap_or(new);
    let told = blocks
        .iter()
        .filter(|block| !is_old(block))
        .filter_map(text_of)
        .any(|text| is_copy(text, new) || is_copy(text, answer));
    if !told {
        let mut block = blocks[first].clone();
        block["text"] = Value::String(as_text(answer));
        blocks.retain(|block| !is_old(block));
        blocks.insert(first, block);
    } else {
        blocks.retain(|block| !is_old(block));
    }
}

/// The block of each item, when the blocks hold all items in their order.
fn item_places(blocks: &[Value], items: &[&Value]) -> Option<Vec<usize>> {
    let mut left = items.iter();
    let mut next = left.next();
    let mut places = Vec::with_capacity(items.len());
    for (at, block) in blocks.iter().enumerate() {
        let Some(item) = next else { break };
        if text_of(block).is_some_and(|text| is_copy(text, item)) {
            places.push(at);
            next = left.next();
        }
    }
    next.is_none().then_some(places)
}

/// The value in an object that has the key `result` alone.
fn wrapped(value: &Value) -> Option<&Value> {
    let object = value.as_object().filter(|object| object.len() == 1)?;
    object.get("result")
}

/// The items of a list that get a block each: lists in it are opened, and
/// `null` has no block.
fn items(value: &Value) -> Vec<&Value> {
    fn open<'a>(value: &'a Value, into: &mut Vec<&'a Value>) {
        match value {
            Value::Array(list) => list.iter().for_each(|item| open(item, into)),
            Value::Null => {}
            item => into.push(item),
        }
    }
    let mut into = Vec::new();
    let value = wrapped(value).unwrap_or(value);
    if value.is_array() {
        open(value, &mut into);
    }
    into
}

fn is_item(text: &str, items: &[&Value]) -> bool {
    items.iter().any(|item| is_copy(text, item))
}

fn structured_content(result: &Value) -> Option<&Value> {
    result
        .get("structuredContent")
        .filter(|value| !value.is_null())
}

fn text_of(block: &Value) -> Option<&str> {
    if block.get("type").and_then(Value::as_str) != Some("text") {
        return None;
    }
    block.get("text").and_then(Value::as_str)
}

/// Compared as values: a backend may format its JSON in its own way.
fn is_copy(text: &str, value: &Value) -> bool {
    if value.as_str() == Some(text) {
        return true;
    }
    let text = without_mark(text);
    value.as_str() == Some(text)
        || serde_json::from_str::<Value>(text).is_ok_and(|parsed| same_value(&parsed, value))
}

/// `1` and `1.0` are one number.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x == y || ((x.is_f64() || y.is_f64()) && x.as_f64() == y.as_f64())
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same_value(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, x)| y.get(key).is_some_and(|y| same_value(x, y)))
        }
        _ => a == b,
    }
}

fn without_mark(text: &str) -> &str {
    text.strip_suffix(TRUNCATED_MARK).unwrap_or(text)
}

/// A number or a word is JSON too, but as text it is prose.
fn is_json_container(text: &str) -> bool {
    let text = without_mark(text);
    text.trim_start().starts_with(['{', '['])
        && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// A string stands without quotes, as a pipeline's string output does.
fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(text: &str) -> Value {
        json!({ "type": "text", "text": text })
    }

    fn result(content: Value, structured: Value) -> Value {
        json!({ "content": content, "structuredContent": structured, "isError": false })
    }

    /// The content and the return value of one plugin step.
    fn followed(before: &Value, mut after: Value) -> (Value, bool) {
        let left = follow_structured_content(before, &mut after);
        (after["content"].clone(), left)
    }

    #[test]
    fn a_copy_follows_the_structured_value_in_any_format() {
        for copy in [
            r#"{"ssn":"123","n":1}"#,
            "{ \"n\": 1,\n  \"ssn\": \"123\" }",
        ] {
            let before = result(json!([text(copy)]), json!({ "ssn": "123", "n": 1 }));
            let mut after = before.clone();
            after["structuredContent"] = json!({ "ssn": "***" });
            assert_eq!(
                followed(&before, after),
                (json!([text(r#"{"ssn":"***"}"#)]), false)
            );
        }
    }

    #[test]
    fn a_string_value_is_written_without_quotes_and_followed_again() {
        let before = result(json!([text(r#"{"id":1}"#)]), json!({ "id": 1 }));
        let mut after = before.clone();
        after["structuredContent"] = json!("<id>1</id>");
        assert!(!follow_structured_content(&before, &mut after));
        assert_eq!(after["content"], json!([text("<id>1</id>")]));

        let mut last = after.clone();
        last["structuredContent"] = json!({ "id": 2 });
        assert_eq!(
            followed(&after, last),
            (json!([text(r#"{"id":2}"#)]), false)
        );
    }

    #[test]
    fn a_copy_with_the_truncated_mark_follows_and_keeps_the_mark() {
        let marked = |json: &str| text(&format!("{json}{TRUNCATED_MARK}"));
        let before = result(json!([marked(r#"{"id":1}"#)]), json!({ "id": 1 }));
        let mut after = before.clone();
        after["structuredContent"] = json!({ "id": 2 });
        assert_eq!(
            followed(&before, after),
            (json!([marked(r#"{"id":2}"#)]), false)
        );

        let mut after = before.clone();
        after["structuredContent"] = json!(null);
        assert_eq!(followed(&before, after), (json!([]), false));
    }

    #[test]
    fn a_copy_goes_with_a_removed_structured_value() {
        let before = result(json!([text("two rows"), text(r#"[1,2]"#)]), json!([1, 2]));
        for removed in [json!(null), json!("absent")] {
            let mut after = before.clone();
            if removed.is_null() {
                after["structuredContent"] = removed;
            } else {
                after.as_object_mut().unwrap().remove("structuredContent");
            }
            assert_eq!(followed(&before, after), (json!([text("two rows")]), false));
        }
    }

    #[test]
    fn a_block_that_the_plugin_wrote_or_that_is_no_copy_stays() {
        let before = result(
            json!([text(r#"{"ssn":"123"}"#), text("prose"), text("42")]),
            json!({ "ssn": "123" }),
        );
        let new = json!({ "ssn": "***" });
        // Both places agree: the plugin did it itself.
        let own = result(
            json!([text(r#"{ "ssn": "***" }"#), text("prose")]),
            new.clone(),
        );
        assert_eq!(
            followed(&before, own.clone()),
            (own["content"].clone(), false)
        );
        // The plugin's own text says something else.
        let other = result(json!([text(r#"{"note":"see below"}"#)]), new.clone());
        assert_eq!(
            followed(&before, other.clone()),
            (other["content"].clone(), true)
        );
    }

    /// The content after a plugin that wrote `new` and left the text.
    fn after_step(content: &Value, old: Value, new: Value) -> Value {
        let before = result(content.clone(), old);
        let mut after = before.clone();
        after["structuredContent"] = new;
        let (content, left) = followed(&before, after);
        assert!(!left, "{content}");
        content
    }

    fn texts(all: &[&str]) -> Value {
        all.iter().map(|one| text(one)).collect()
    }

    #[test]
    fn the_text_of_a_wrapped_value_follows() {
        let wrap = |value: Value| json!({ "result": value });
        for (old_text, old, new, new_text) in [
            ("123", json!("123"), json!("***"), "***"),
            ("5", json!(5), json!(0), "0"),
            ("1.0", json!(1), json!(2.5), "2.5"),
            (r#"["123"]"#, json!(["123"]), json!(["***"]), r#"["***"]"#),
            (r#"["123", 1]"#, json!(["123", 1]), json!([]), "[]"),
        ] {
            assert_eq!(
                after_step(&texts(&[old_text]), wrap(old), wrap(new)),
                texts(&[new_text])
            );
        }
        assert_eq!(
            after_step(&texts(&["123"]), wrap(json!("123")), json!({ "a": 1 })),
            texts(&[r#"{"a":1}"#])
        );
    }

    #[test]
    fn a_block_for_each_item_follows_its_item() {
        let two = texts(&["two rows", "a", "123"]);
        for wrap in [|v: Value| json!({ "result": v }), |v: Value| v] {
            assert_eq!(
                after_step(&two, wrap(json!(["a", "123"])), wrap(json!(["a", "***"]))),
                texts(&["two rows", "a", "***"])
            );
        }
        // Lists in the list are opened, and null has no block.
        assert_eq!(
            after_step(
                &texts(&["1", r#"{"ssn":"123"}"#]),
                json!({ "result": [[1, null], [], [{ "ssn": "123" }]] }),
                json!({ "result": [[1, null], [], [{ "ssn": "***" }]] }),
            ),
            texts(&["1", r#"{"ssn":"***"}"#])
        );
        // The same text twice: each block takes the item of its place.
        assert_eq!(
            after_step(
                &texts(&["1", "1"]),
                json!({ "result": [1, 1] }),
                json!({ "result": [1, 2] })
            ),
            texts(&["1", "2"])
        );
        // One more copy of an item goes when the item changed, and stays when
        // it did not.
        for (content, followed) in [
            (["123", "x", "123"], &["x", "***"][..]),
            (["x", "123", "123"], &["x", "***"]),
            (["x", "x", "123"], &["x", "x", "***"]),
            (["x", "123", "x"], &["x", "***", "x"]),
        ] {
            assert_eq!(
                after_step(
                    &texts(&content),
                    json!({ "result": ["x", "123"] }),
                    json!({ "result": ["x", "***"] })
                ),
                texts(followed)
            );
        }
    }

    #[test]
    fn items_without_a_place_become_one_block() {
        let old = json!({ "result": ["a", "123"] });
        let content = texts(&["two rows", "a", "123"]);
        for (new, answer) in [
            (json!({ "result": ["a"] }), r#"["a"]"#),
            (json!({ "result": [] }), "[]"),
            (json!({ "result": ["a", null] }), r#"["a",null]"#),
            (json!({ "result": ["a", "b", "c"] }), r#"["a","b","c"]"#),
            (json!({ "result": "none" }), "none"),
            (
                json!({ "result": ["a", "***"], "more": 1 }),
                r#"{"result":["a","***"],"more":1}"#,
            ),
        ] {
            let after = after_step(&content, old.clone(), new);
            assert_eq!(after.as_array().unwrap().len(), 2, "{after}");
            assert_eq!(after[0], text("two rows"));
            assert!(is_copy(
                after[1]["text"].as_str().unwrap(),
                &serde_json::from_str(answer).unwrap_or(json!(answer))
            ));
        }
        // Blocks that never held the whole list.
        assert_eq!(
            after_step(&texts(&["123"]), old.clone(), json!({ "result": ["***"] })),
            texts(&[r#"["***"]"#])
        );
        // Without a value, no item stays.
        let before = result(content, old);
        let mut after = before.clone();
        after["structuredContent"] = json!(null);
        assert_eq!(followed(&before, after), (texts(&["two rows"]), false));
    }

    #[test]
    fn items_that_the_plugin_wrote_itself_stay() {
        let before = result(texts(&["a", "123"]), json!({ "result": ["a", "123"] }));
        for (content, new) in [
            (texts(&["a", "***"]), json!({ "result": ["a", "***"] })),
            (texts(&["a"]), json!({ "result": ["a"] })),
            (texts(&["123", "a"]), json!({ "result": ["123", "a"] })),
        ] {
            let own = result(content.clone(), new);
            assert_eq!(followed(&before, own), (content, false));
        }
        // Its own text in one block does not keep the other block old.
        let half = result(texts(&["A", "123"]), json!({ "result": ["a", "***"] }));
        assert_eq!(followed(&before, half), (texts(&["A", "***"]), false));
    }

    #[test]
    fn numbers_are_compared_by_value() {
        assert_eq!(
            after_step(
                &texts(&[r#"{"n":1.0}"#]),
                json!({ "n": 1 }),
                json!({ "n": 2 })
            ),
            texts(&[r#"{"n":2}"#])
        );
        assert!(!same_value(
            &json!(9_007_199_254_740_993_u64),
            &json!(9_007_199_254_740_992_u64)
        ));
    }

    #[test]
    fn a_step_that_leaves_the_structured_value_changes_no_text() {
        let before = result(json!([text(r#"{"a":1}"#)]), json!({ "a": 1 }));
        let mut after = before.clone();
        after["content"] = json!([text("a summary")]);
        assert_eq!(
            followed(&before, after),
            (json!([text("a summary")]), false)
        );

        let plain = json!({ "content": [text(r#"{"a":1}"#)], "isError": false });
        let mut after = plain.clone();
        after["structuredContent"] = json!({ "a": 2 });
        assert_eq!(followed(&plain, after), (plain["content"].clone(), false));

        // The payload of an event has no such shape.
        let event = json!({ "ssn": "123" });
        let mut after = json!("masked");
        assert!(!follow_structured_content(&event, &mut after));
        assert_eq!(after, json!("masked"));
    }

    #[test]
    fn other_blocks_and_other_fields_stay() {
        let link = json!({ "type": "resource_link", "uri": "file:///a", "name": "a" });
        let copy = json!({
            "type": "text", "text": r#"{"a":1}"#, "annotations": { "priority": 1.0 }
        });
        let before = result(json!([link, copy]), json!({ "a": 1 }));
        let mut after = before.clone();
        after["structuredContent"] = json!({ "a": 2 });
        let mut expected = copy.clone();
        expected["text"] = json!(r#"{"a":2}"#);
        assert_eq!(followed(&before, after), (json!([link, expected]), false));
    }
}
