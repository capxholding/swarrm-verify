// Apache-2.0 (public verifier repo)
//! Recompute the complete two-party package; a bundle signature is not a statement proof.
use crate::{body_of, collect_key_entries, disclosure_commitment, disclosure_fields, hex, jcs, receipt_hash_hex, sha256, trust, verify_bundle_facts, MAX_BUNDLE_BYTES};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const FIELDS: &[&str] = &["action_type", "external_ref", "value", "amount", "amount_band", "currency", "counterparty", "counterparty_class", "recipient", "status", "result", "mandate_present"];
const OPEN: [&str; 2] = ["amount_exact", "counterparty_id"];
const INCLUDED: &str = " This package includes exact payment values and nonces for the disclosed fields. Anyone with the package can read them.";
const WITHHELD: &str = " No exact payment values were disclosed. Matching bands and classes alone cannot establish agreement.";
const SCOPE: &str = "This reconciliation reports what each party's independently verified bundle can support. It does not determine fault, intent, liability, or which party's record reflects what actually happened. Absence of a receipt from a presented export is absence of support, not proof that no event occurred.";
const CONFLICT: &str = "Both parties' verified bundles carry receipts for this claim; the named material fields do not carry the same values. This reconciliation reports the disagreement; it does not determine which record is accurate.";
const ONE_SIDED: &str = "Both parties' verified bundles carry receipts for this claim, but one or more named material fields are carried by only one side. The presented evidence therefore cannot establish material agreement.";
const AGREEMENT: &str = "Both parties' verified bundles carry receipts for this claim and every material field carried by both sides matches.";

type Claims = BTreeMap<String, Vec<Value>>;
type DisputeInputs<'a> = ([&'a str; 2], &'a Map<String, Value>, Vec<&'a str>);
struct Party {
    claims: Claims,
    facts: Value,
}

fn nonempty(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}

fn labels(package: &Value) -> Option<[&str; 2]> {
    let [a, b] = package["party_labels"].as_array()?.as_slice() else { return None };
    let labels = [nonempty(a)?, nonempty(b)?];
    let bundles = package["bundles"].as_object()?;
    if labels[0] == labels[1] || bundles.len() != 2 || !labels.iter().all(|label| bundles.get(*label).is_some_and(Value::is_object)) {
        return None;
    }
    Some(labels)
}

fn inputs(package: &Value) -> Option<DisputeInputs<'_>> {
    let labels = labels(package)?;
    let claims: Vec<_> = package["contested_claims"].as_array()?.iter().map(nonempty).collect::<Option<_>>()?;
    if !claims.windows(2).all(|pair| pair[0] < pair[1]) {
        return None;
    }
    Some((labels, package["bundles"].as_object()?, claims))
}

fn currency_view(view: &mut Map<String, Value>) {
    use crate::action::currency_key;
    if let Some(code) = view.get("currency").and_then(Value::as_str) {
        view.insert("currency".into(), json!(currency_key(code)));
    }
    if let Some((band, code)) = view.get("amount_band").and_then(Value::as_str).and_then(|b| b.split_once(' ')) {
        view.insert("amount_band".into(), json!(format!("{band} {}", currency_key(code))));
    }
}

fn party(bundle: &Value, complete: Option<bool>, disclosures: &[Value], current: bool) -> Option<Party> {
    let mut pending = BTreeMap::new();
    for package in disclosures {
        let (hash, field, domain, nonce, bytes) = disclosure_fields(package)?;
        if !matches!((field.as_str(), domain.as_str()), ("amount_exact", "evd/v1/payment.amount") | ("counterparty_id", "evd/v1/payment.counterparty")) || bytes.is_empty() {
            return None;
        }
        let digest = disclosure_commitment(&domain, &bytes, &nonce);
        let fields = pending.entry(hash).or_insert_with(BTreeMap::new);
        if fields.insert(field, (String::from_utf8(bytes).ok()?, digest)).is_some() {
            return None;
        }
    }
    let entries = bundle["entries"].as_array()?;
    let keys = collect_key_entries(entries);
    let root = receipt_hash_hex(keys.first()?.1)?;
    let mut claims = Claims::new();
    let mut uncorrelated = 0;
    for entry in entries {
        let body = body_of(&entry["envelope"])?;
        if body["agent_id"].as_str()?.starts_with('_') {
            continue;
        }
        let Some(id) = nonempty(&body["context"]["action_id"]) else {
            uncorrelated += 1;
            continue;
        };
        let hash = receipt_hash_hex(&entry["envelope"])?;
        let mut view: Map<_, _> = FIELDS[1..].iter().filter_map(|&field| Some((field.into(), body["context"].get(field)?.clone()))).collect();
        if current {
            currency_view(&mut view);
        }
        view.insert("action_type".into(), body["action_type"].clone());
        for (field, (text, digest)) in pending.remove(&hash).unwrap_or_default() {
            if body["action_type"] != "payment.execute" || body["commitments"][&field] != digest {
                return None;
            }
            view.insert(field, json!(text));
        }
        view.insert("_receipt_hash".into(), json!(hash));
        claims.entry(id.into()).or_default().push(Value::Object(view));
    }
    pending.is_empty().then_some(())?;
    let facts = json!({"origin": bundle["origin"], "trust_root": root, "export_complete": complete,
        "claims": claims.len(), "uncorrelated_receipts": uncorrelated});
    Some(Party { claims, facts })
}

// v1 orders distinct material values by Python json.dumps(sort_keys=True),
// including ASCII escapes and its float exponent spelling. This is not JCS.
fn ascii_string(text: &str) -> String {
    let encoded = serde_json::to_string(text).expect("JSON string serialization");
    let mut out = String::new();
    for unit in encoded.encode_utf16() {
        if unit < 127 {
            out.push(char::from(unit as u8));
        } else {
            out.push_str(&format!("\\u{unit:04x}"));
        }
    }
    out
}

fn float_text(number: &serde_json::Number) -> Option<String> {
    let raw = number.to_string();
    let (mantissa, exponent) = raw.split_once('e').unwrap_or((&raw, "0"));
    let exponent: i32 = exponent.parse().ok()?;
    let negative = mantissa.starts_with('-');
    let mantissa = mantissa.trim_start_matches('-');
    let point = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let digits = mantissa.replace('.', "");
    let zeros = digits.bytes().take_while(|byte| *byte == b'0').count();
    if zeros == digits.len() {
        return Some(if negative { "-0.0" } else { "0.0" }.into());
    }
    let power = point + exponent - zeros as i32 - 1;
    let digits = digits[zeros..].trim_end_matches('0');
    let sign = if negative { "-" } else { "" };
    if !(-4..16).contains(&power) {
        let fraction = if digits.len() > 1 { format!(".{}", &digits[1..]) } else { String::new() };
        return Some(format!("{sign}{}{fraction}e{power:+03}", &digits[..1]));
    }
    let point = power + 1;
    let body = if point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}.0", "0".repeat(point as usize - digits.len()))
    } else {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    };
    Some(format!("{sign}{body}"))
}

pub(crate) fn value_key(value: &Value) -> Option<String> {
    Some(match value {
        Value::String(text) => ascii_string(text),
        Value::Number(number) if number.is_f64() => float_text(number)?,
        Value::Array(items) => format!("[{}]", items.iter().map(value_key).collect::<Option<Vec<_>>>()?.join(", ")),
        Value::Object(items) => {
            let pairs = items.iter().map(|(key, value)| Some(format!("{}: {}", ascii_string(key), value_key(value)?))).collect::<Option<Vec<_>>>()?;
            format!("{{{}}}", pairs.join(", "))
        }
        _ => value.to_string(),
    })
}

fn values<'a>(views: &'a [Value], field: &str) -> Option<BTreeMap<String, &'a Value>> {
    views.iter().filter_map(|view| view.get(field)).map(|v| Some((value_key(v)?, v))).collect()
}

fn exact_floor(a: &[Value], b: &[Value]) -> bool {
    ["amount_exact", "counterparty_id", "currency"].iter().all(|&field| nonempty(&a[0][field]).is_some() && a.iter().chain(b).all(|v| v[field] == a[0][field]))
}

fn compare(a: &[Value], b: &[Value], labels: [&str; 2], v2: bool, result: &mut Value) -> Option<(&'static str, String)> {
    let mut agreed = Vec::new();
    let mut conflicts = Map::new();
    let mut one_sided = Map::new();
    for &field in FIELDS.iter().chain(&OPEN) {
        let (va, vb) = (values(a, field)?, values(b, field)?);
        if va.is_empty() != vb.is_empty() {
            one_sided.insert(field.into(), json!(labels[usize::from(va.is_empty())]));
        } else if !va.keys().eq(vb.keys()) {
            conflicts.insert(field.into(), json!({labels[0]: va.into_values().collect::<Vec<_>>(), labels[1]: vb.into_values().collect::<Vec<_>>()}));
        } else if !va.is_empty() {
            agreed.push(field);
        }
    }
    let (outcome, statement) = if !conflicts.is_empty() {
        ("CONFLICT", CONFLICT)
    } else if !one_sided.is_empty() {
        ("UNSUPPORTED", ONE_SIDED)
    } else if !v2 || exact_floor(a, b) {
        ("AGREEMENT", AGREEMENT)
    } else if OPEN.iter().any(|f| agreed.contains(f)) {
        ("UNCOMPARABLE", "The receipts do not establish one comparable exact amount, currency and counterparty across every retry.")
    } else {
        ("UNCOMPARABLE", "The exact amount and counterparty were not compared.")
    };
    result["agreed_fields"] = json!(agreed);
    result["conflicting_fields"] = Value::Object(conflicts);
    result["one_sided_fields"] = Value::Object(one_sided);
    Some((outcome, statement.to_owned()))
}

fn statement(id: &str, parties: [&Party; 2], labels: [&str; 2], v2: bool) -> Option<Value> {
    let views = parties.map(|p| p.claims.get(id).map_or(&[][..], Vec::as_slice));
    let supported: Vec<_> = (0..2).filter(|i| !views[*i].is_empty()).collect();
    let mut result = json!({"claim_id": id, "supported_by": supported.iter().map(|i| labels[*i]).collect::<Vec<_>>(),
        "unsupported_by": (0..2).filter(|i| views[*i].is_empty()).map(|i| labels[i]).collect::<Vec<_>>(),
        "receipt_hashes": {labels[0]: views[0].iter().map(|v| &v["_receipt_hash"]).collect::<Vec<_>>(), labels[1]: views[1].iter().map(|v| &v["_receipt_hash"]).collect::<Vec<_>>()}});
    let (outcome, text) = match supported.as_slice() {
        [_, _] => compare(views[0], views[1], labels, v2, &mut result)?,
        [holder] => {
            let lacking = 1 - holder;
            let note = if parties[lacking].facts["export_complete"].is_null() { "its export makes no completeness claim" } else { "its signed export manifest proves the presented set intact, not that the party's log holds nothing else" };
            ("UNSUPPORTED", format!("{}'s verified bundle carries a receipt for this claim; {}'s verified bundle contains none, and {note}. Absence of support is not proof that no event occurred.", labels[*holder], labels[lacking]))
        }
        _ => ("UNSUPPORTED", "Neither party's verified bundle carries a receipt supporting this claim.".into()),
    };
    result["outcome"] = json!(outcome);
    result["statement"] = json!(text);
    result["contested"] = json!(outcome != "AGREEMENT");
    Some(result)
}

fn version(package: &Value) -> Option<(&'static str, Option<&Map<String, Value>>)> {
    nonempty(&package["case_ref"])?;
    package["reconciliation"].as_object()?;
    let schema = match (package["schema"].as_str()?, package.as_object()?.len()) {
        ("evd/dispute-artifact/v1", 6) => return Some(("evd/two-party-reconciliation/v1", None)),
        ("evd/dispute-artifact/v2", 7) => "evd/two-party-reconciliation/v2",
        ("evd/dispute-artifact/v3", 7) => "evd/two-party-reconciliation/v3",
        _ => return None,
    };
    Some((schema, Some(package["disclosures"].as_object().filter(|data| data.len() == 2)?)))
}

fn verified_pair(bundles: [&Value; 2], labels: [&str; 2], opened: Option<&Map<String, Value>>, current: bool) -> Option<(Party, Party, String)> {
    let (da, db, note): (&[Value], &[Value], _) = if let Some(data) = opened {
        let [Some(a), Some(b)] = labels.map(|name| data.get(name).and_then(Value::as_array)) else { return None };
        (a, b, if a.is_empty() && b.is_empty() { WITHHELD } else { INCLUDED })
    } else {
        (&[], &[], "")
    };
    let mut scope = format!("{SCOPE}{note}");
    if current && !da.iter().chain(db).any(|p| p["field"] == "amount_exact") {
        scope.push_str(" For payment amounts, only currency and order of magnitude can be compared.");
    }
    let [a, b] = bundles.map(|v| verify_bundle_facts(v, None));
    (a.ok && b.ok).then_some(())?;
    Some((party(bundles[0], a.complete, da, current)?, party(bundles[1], b.complete, db, current)?, scope))
}

pub(crate) fn reverify(package: &Value) -> Option<Value> {
    let (schema, opened) = version(package)?;
    let (labels, bundles, contested) = inputs(package)?;
    let (a, b, scope) = verified_pair(labels.map(|name| &bundles[name]), labels, opened, schema == "evd/two-party-reconciliation/v3")?;
    if a.facts["origin"] == b.facts["origin"] || a.facts["trust_root"] == b.facts["trust_root"] {
        return None;
    }
    let population: BTreeSet<&str> = a.claims.keys().chain(b.claims.keys()).map(String::as_str).chain(contested).collect();
    let claims: Vec<_> = population.into_iter().map(|id| statement(id, [&a, &b], labels, opened.is_some())).collect::<Option<_>>()?;
    let mut summary = Map::new();
    for outcome in ["AGREEMENT", "CONFLICT", "UNSUPPORTED"].into_iter().chain(opened.map(|_| "UNCOMPARABLE")) {
        summary.insert(outcome.into(), json!(claims.iter().filter(|claim| claim["outcome"] == outcome).count()));
    }
    summary.insert("contested".into(), json!(claims.iter().filter(|claim| claim["contested"] == true).count()));
    let recomputed = json!({"schema": schema, "scope": scope,
        "parties": {labels[0]: a.facts, labels[1]: b.facts}, "claims": claims, "summary": summary});
    // Compare types as well as values; JSON booleans must not stand in for counts.
    (value_key(&recomputed)? == value_key(&package["reconciliation"])?).then_some(recomputed)
}

pub(crate) fn verify_json(raw: &[u8]) -> Option<(Value, String)> {
    if raw.len() > 2 * MAX_BUNDLE_BYTES {
        return None;
    }
    let package = trust::strict_json(raw)?;
    let reconciliation = reverify(&package)?;
    Some((reconciliation, hex(&sha256(&jcs::canonical_checked(&package)?))))
}
