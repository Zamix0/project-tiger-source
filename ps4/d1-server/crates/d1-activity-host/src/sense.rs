// SPDX-FileCopyrightText: Copyright 2026 Destiny 1 Preservation Project
// SPDX-License-Identifier: GPL-2.0-or-later
//! ⭐ Live squad counts from the client's udt 6 `sensor_sense_update` (56578), opt-in.
//!
//! `D1_AH_SENSE_SCHEMAS=KIND:TAG,...` (hex or decimal, e.g. `1:0x80800357,3:0x80800830`) turns it
//! on. The decoder is [`d1_oracle::sensor_sense`]: it needs a B tag for **every** kind the world
//! sends and refuses a packet that names an unmapped kind, so list all of the world's kinds (read
//! them with `d1-winguest.py sensor-clients --all --types`).
//!
//! The squad B image (tag [`SQUAD_B_TAG`], 160 bytes) carries the squad's live-member count at
//! `+0x0C`. Run sense35 (28 Oct 2026) measured it natively: Divide squad 17 went 1 -> 0 at the
//! moment the client reported the Vandal kill (incidents 2389/3056/2462/2512/3246/3856), and the
//! other eleven squads stayed at 1. Only changes the decoder actually observed at `+0x0C` are
//! reported, so a zero-seeded image whose count was never sent is not a kill.
//!
//! The decoder runs Unicorn (`!Send`), so it lives on its own thread: the connection submits raw
//! payloads without waiting and drains the counts on its next frame, which keeps the heartbeat and
//! the codec worker off this path.

use std::collections::{BTreeSet, HashMap};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};

/// The squad sense B image (kind 1 in the Divide's group `0x9243DFFB`).
pub const SQUAD_B_TAG: u32 = 0x8080_0357;
/// The live-member count in the squad B image (native writer `0x105330`).
pub const LIVE_COUNT_AT: usize = 0x0C;

/// The player monitor's sense kind and B tag (the client's own writer FUN_00129a00, 56578).
pub const PLAYER_MONITOR_KIND: u8 = 0x1C;
pub const PLAYER_MONITOR_TAG: u32 = 0x8080_05C3;
/// The i32 count of players inside, in the 12-byte player monitor image.
pub const MONITOR_COUNT_AT: usize = 4;

/// One observed change of a squad's live-member count (kind 1) or of a player monitor's count
/// (kind [`PLAYER_MONITOR_KIND`]; `live` is then the monitor's count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SquadCount {
    pub group: u32,
    pub kind: u8,
    pub index: i16,
    pub live: i32,
}

/// Parse `KIND:TAG,...`. Kinds and tags take `0x` hex or decimal.
pub fn parse_schemas(s: &str) -> Option<HashMap<u8, u32>> {
    let num = |t: &str| {
        let t = t.trim();
        t.strip_prefix("0x").map_or_else(|| t.parse::<u32>().ok(), |h| u32::from_str_radix(h, 16).ok())
    };
    let mut out = HashMap::new();
    for pair in s.split(',').filter(|p| !p.trim().is_empty()) {
        let (k, t) = pair.split_once(':')?;
        let (kind, tag) = (u8::try_from(num(k)?).ok()?, num(t)?);
        if out.insert(kind, tag).is_some_and(|old| old != tag) { return None; }
    }
    (!out.is_empty()).then_some(out)
}

/// The squad counts a decoded frame changed.
pub fn squad_counts(frame: &d1_oracle::sensor_sense::SenseFrame) -> Vec<SquadCount> {
    frame
        .entries
        .iter()
        .filter(|e| e.tag == SQUAD_B_TAG && e.name.kind == 1 && e.name.index >= 0)
        .filter(|e| e.changed_offsets.iter().any(|o| (LIVE_COUNT_AT..LIVE_COUNT_AT + 4).contains(o)))
        .filter_map(|e| {
            let b = e.image.get(LIVE_COUNT_AT..LIVE_COUNT_AT + 4)?;
            Some(SquadCount {
                group: e.name.group,
                kind: e.name.kind,
                index: e.name.index,
                live: i32::from_le_bytes(b.try_into().ok()?),
            })
        })
        .collect()
}

/// The player monitor counts a decoded frame changed (kind 0x1C, count at image `+4`). The baseline
/// is all zeros, so only a decoded change of those four bytes counts. `live` is the raw i32.
pub fn player_monitor_counts(frame: &d1_oracle::sensor_sense::SenseFrame) -> Vec<SquadCount> {
    frame
        .entries
        .iter()
        .filter(|e| e.tag == PLAYER_MONITOR_TAG && e.name.kind == PLAYER_MONITOR_KIND && e.name.index >= 0)
        .filter(|e| e.changed_offsets.iter().any(|o| (MONITOR_COUNT_AT..MONITOR_COUNT_AT + 4).contains(o)))
        .filter_map(|e| {
            let b = e.image.get(MONITOR_COUNT_AT..MONITOR_COUNT_AT + 4)?;
            Some(SquadCount {
                group: e.name.group,
                kind: e.name.kind,
                index: e.name.index,
                live: i32::from_le_bytes(b.try_into().ok()?),
            })
        })
        .collect()
}

/// One successfully decoded frame, tied to the connection/world epoch that queued it.
#[derive(Debug)]
pub struct SenseUpdate {
    pub epoch: u64,
    pub generation: u8,
    pub counts: Vec<SquadCount>,
    /// D1_AH_SCRIPTS: squad state bytes for the script bridge (`script_bridge::squad_sense`).
    pub squads: Vec<crate::script_bridge::SquadSense>,
    /// D1_AH_SCRIPTS_READY_ON_SENSE: the player-row (kind 0xC) entries of the frame.
    pub player_rows: Vec<crate::script_bridge::PlayerRowSense>,
}

/// Evidence for an explicitly authored cohort. Zero seeds and negative counts cannot clear it.
#[derive(Debug, Default)]
pub struct SquadObservations {
    epoch: u64,
    generation: Option<u8>,
    ready: bool,
    counts: HashMap<(u32, i16), (i32, bool)>,
}

impl SquadObservations {
    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn reset(&mut self) {
        self.epoch = self.epoch.checked_add(1).expect("sense epoch exhausted");
        self.generation = None;
        self.ready = false;
        self.counts.clear();
    }
    pub fn set_ready(&mut self, ready: bool) { self.ready = ready; }
    pub fn apply(&mut self, update: SenseUpdate) {
        if update.epoch != self.epoch { return; }
        if self.generation != Some(update.generation) {
            self.counts.clear();
            self.generation = Some(update.generation);
        }
        for c in update.counts {
            if c.kind != 1 || c.index < 0 { continue; }
            let key = (c.group, c.index);
            if c.live < 0 {
                self.counts.remove(&key);
                continue;
            }
            let e = self.counts.entry(key).or_insert((0, false));
            if e.0 != c.live {
                tracing::info!("⭐ squad {:#010x}/0x1/{} live members {} -> {}", c.group, c.index, e.0, c.live);
            }
            *e = (c.live, e.1 || c.live > 0);
        }
    }
    pub fn cleared(&self, group: u32, cohort: &[i16]) -> bool {
        self.ready && !cohort.is_empty() && cohort.iter().all(|i| {
            self.counts.get(&(group, *i)) == Some(&(0, true))
        })
    }
}

/// The refusal text plus the raw payload that caused it, so one hosted occurrence is enough to
/// replay the fault offline (issue #804 logged only the register dump). Bounded to 1 KiB of hex.
pub fn failure_report(error: &str, payload: &[u8]) -> String {
    const SHOWN: usize = 512;
    let hex: String = payload.iter().take(SHOWN).map(|b| format!("{b:02x}")).collect();
    let more = if payload.len() > SHOWN { "..." } else { "" };
    format!("{error} [udt 6 payload, {} bytes: {hex}{more}]", payload.len())
}

/// Explicit opt-in for the native `d1-rsat` udt 6 sense decoder (`D1_AH_SENSE_NATIVE=1`).
/// Off by default so the existing `d1-oracle` decoder stays unchanged unless opted in.
pub fn native_sense_enabled() -> bool {
    std::env::var("D1_AH_SENSE_NATIVE").is_ok_and(|v| v == "1")
}

/// Hybrid udt 6 decoder: native RSAT (`d1-rsat`) first, dynamically registering any statically
/// unsupported kind-`0x22` descriptor tag in a per-tag `d1_oracle::ObjectOracle` fallback.
/// Real wire/runtime errors fail closed without fallback.
struct HybridSenseCodec {
    rsat: &'static d1_rsat::Schemas,
    oracles: HashMap<u32, (BTreeSet<u32>, d1_oracle::ObjectOracle)>,
}

impl HybridSenseCodec {
    fn new(rsat: &'static d1_rsat::Schemas) -> Self {
        Self { rsat, oracles: HashMap::new() }
    }

    fn oracle_decode(
        &mut self,
        tag: u32,
        extra_tag: Option<u32>,
        payload: &[u8],
        seed: &[u8],
    ) -> d1_rsat::Result<d1_rsat::Decoded> {
        let needs_rebuild = match self.oracles.get(&tag) {
            None => true,
            Some((types, _)) => extra_tag.is_some_and(|t| t != tag && !types.contains(&t)),
        };
        if needs_rebuild {
            let mut types: BTreeSet<u32> = self
                .oracles
                .get(&tag)
                .map(|(t, _)| t.clone())
                .unwrap_or_else(|| d1_oracle::sensor::TYPED_VALUE_TYPES.iter().copied().collect());
            if let Some(t) = extra_tag.filter(|&t| t != tag) {
                types.insert(t);
            }
            let list: Vec<u32> = types.iter().copied().collect();
            let oracle = d1_oracle::ObjectOracle::with_types(tag, &list)
                .map_err(|e| d1_rsat::RsatError::Frame(e.to_string()))?;
            self.oracles.insert(tag, (types, oracle));
        }
        let (_, oracle) = self.oracles.get_mut(&tag).unwrap();
        let d = oracle
            .decode_replicated(payload, seed)
            .map_err(|e| d1_rsat::RsatError::Frame(e.to_string()))?;
        Ok(d1_rsat::Decoded { tag: d.tag, bits: u64::from(d.bits), object: d.object })
    }
}

impl d1_rsat::sensor_sense::SenseCodec for HybridSenseCodec {
    fn name(&mut self, payload: &[u8]) -> d1_rsat::Result<d1_rsat::Decoded> {
        d1_rsat::Decoder::new(self.rsat).decode(d1_rsat::sensor::TAG_NAME_REF, payload)
    }

    fn size(&mut self, tag: u32) -> d1_rsat::Result<usize> {
        Ok(self.rsat.get(tag)?.struct_size as usize)
    }

    fn body(&mut self, tag: u32, payload: &[u8], seed: &[u8]) -> d1_rsat::Result<d1_rsat::Decoded> {
        match d1_rsat::Decoder::new(self.rsat).decode_replicated(tag, payload, seed) {
            Ok(d) => Ok(d),
            Err(d1_rsat::RsatError::Unsupported { tag: missing_tag, what, .. }) => {
                tracing::info!(
                    "udt 6 native RSAT fallback for {tag:#010x} (unsupported {missing_tag:#010x}: {what}); using client codec"
                );
                self.oracle_decode(tag, Some(missing_tag), payload, seed)
            }
            Err(e) => Err(e),
        }
    }
}

fn to_oracle_frame(f: d1_rsat::sensor_sense::SenseFrame) -> d1_oracle::sensor_sense::SenseFrame {
    use d1_oracle::sensor_sense::{SenseEntry, SenseFrame, SenseName};
    SenseFrame {
        initial_flag: f.initial_flag,
        generation: f.generation,
        padding_bits: f.padding_bits,
        entries: f
            .entries
            .into_iter()
            .map(|e| SenseEntry {
                name: SenseName { group: e.name.group, kind: e.name.kind, index: e.name.index },
                tag: e.tag,
                revision: e.revision,
                body_bits: e.body_bits,
                reused_observation: e.reused_observation,
                changed_offsets: e.changed_offsets,
                image: e.image,
            })
            .collect(),
    }
}

enum WorkerDecoder {
    Native {
        schemas: HashMap<u8, u32>,
        codec: HybridSenseCodec,
        observations: d1_rsat::sensor_sense::Observations,
    },
    Oracle(d1_oracle::sensor_sense::SenseDecoder),
}

impl WorkerDecoder {
    fn new(schemas: HashMap<u8, u32>) -> Result<Self, String> {
        if native_sense_enabled() {
            if let Ok(rsat) = d1_rsat::schemas() {
                if rsat.cells.name == "later-56578"
                    && rsat.check_decode(d1_rsat::sensor::TAG_NAME_REF).is_ok()
                {
                    return Ok(Self::Native {
                        schemas,
                        codec: HybridSenseCodec::new(rsat),
                        observations: d1_rsat::sensor_sense::Observations::default(),
                    });
                }
            }
        }
        d1_oracle::sensor_sense::SenseDecoder::new(schemas)
            .map(Self::Oracle)
            .map_err(|e| e.to_string())
    }

    fn decode(&mut self, payload: &[u8]) -> Result<d1_oracle::sensor_sense::SenseFrame, String> {
        match self {
            Self::Native { schemas, codec, observations } => {
                d1_rsat::sensor_sense::decode_frame_with(payload, schemas, codec, observations)
                    .map(to_oracle_frame)
                    .map_err(|e| e.to_string())
            }
            Self::Oracle(d) => d.decode(payload).map_err(|e| e.to_string()),
        }
    }
}

/// Bounded, connection-owned decoder. No global baselines or result receiver.
/// On a lost/refused delta, fail closed until the next connection/world epoch. Reconstructing
/// a decoder from later deltas would invent a baseline. Dropping this object closes its queues.
pub struct SenseWorker {
    epoch: u64,
    tx: SyncSender<Vec<u8>>,
    out: Receiver<Result<SenseUpdate, String>>,
    pending: usize,
    failed: bool,
}

impl SenseWorker {
    pub fn from_env(epoch: u64) -> Option<Self> {
        let spec = std::env::var("D1_AH_SENSE_SCHEMAS").ok()?;
        let Some(schemas) = parse_schemas(&spec) else {
            tracing::warn!("D1_AH_SENSE_SCHEMAS={spec:?} is not unambiguous KIND:TAG,...; squad counts are off");
            return None;
        };
        let (tx, rx) = sync_channel::<Vec<u8>>(32);
        let (otx, out) = sync_channel(32);
        std::thread::Builder::new().name("d1-ah-sense".into()).spawn(move || {
            let mut decoder = match WorkerDecoder::new(schemas) {
                Ok(d) => d,
                Err(e) => { let _ = otx.send(Err(e)); return; }
            };
            while let Ok(payload) = rx.recv() {
                let update = decoder.decode(&payload).map(|frame| SenseUpdate {
                    epoch, generation: frame.generation, counts: squad_counts(&frame).into_iter().chain(player_monitor_counts(&frame)).collect(),
                    squads: crate::script_bridge::squad_sense(&frame),
                    player_rows: crate::script_bridge::player_row_senses(&frame),
                }).map_err(|e| failure_report(&e, &payload));
                let failed = update.is_err();
                if otx.send(update).is_err() || failed { return; }
            }
        }).ok()?;
        tracing::info!("udt 6 squad decoder created for epoch {epoch}");
        Some(Self { epoch, tx, out, pending: 0, failed: false })
    }
    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn submit(&mut self, payload: &[u8]) {
        if self.failed { return; }
        // Bound both queue depth and payload memory. Never discard a delta and keep trusting
        // the baseline: an overload poisons this epoch's kill evidence instead.
        if payload.len() > 64 * 1024 || self.tx.try_send(payload.to_vec()).is_err() {
            self.fail("sense input unavailable/full/oversized; HOLD until next world or connection");
        } else {
            self.pending += 1;
        }
    }
    fn fail(&mut self, reason: &str) {
        if !self.failed { tracing::warn!("squad evidence invalidated: {reason}"); }
        self.failed = true;
    }
    pub fn drain(&mut self) -> Vec<SenseUpdate> {
        let mut updates = Vec::new();
        if self.failed { return updates; }
        loop {
            match self.out.try_recv() {
                Ok(Ok(update)) => {
                    self.pending = self.pending.saturating_sub(1);
                    updates.push(update);
                }
                Ok(Err(e)) => { self.fail(&e); break; }
                Err(TryRecvError::Disconnected) => { self.fail("sense decoder exited"); break; }
                Err(TryRecvError::Empty) => break,
            }
        }
        updates
    }
    pub fn ready(&self) -> bool { !self.failed && self.pending == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemas_take_hex_and_decimal_and_refuse_junk() {
        let s = parse_schemas("1:0x80800357, 0x1c:0x808005C3,3:2155874352").unwrap();
        assert_eq!(s[&1], 0x8080_0357);
        assert_eq!(s[&0x1C], 0x8080_05C3);
        assert_eq!(s[&3], 2_155_874_352);
        assert!(parse_schemas("").is_none());
        assert!(parse_schemas("1=0x80800357").is_none());
        assert!(parse_schemas("300:1").is_none());
        assert!(parse_schemas("1:1,1:2").is_none());
        assert_eq!(parse_schemas("1:1,1:1").unwrap()[&1], 1);
    }

    fn count(group: u32, index: i16, live: i32) -> SquadCount {
        SquadCount { group, kind: 1, index, live }
    }

    fn apply(o: &mut SquadObservations, generation: u8, counts: Vec<SquadCount>) {
        o.apply(SenseUpdate { epoch: o.epoch(), generation, counts, squads: vec![], player_rows: vec![] });
        o.set_ready(true);
    }

    #[test]
    fn cohort_requires_every_member_alive_then_exactly_zero() {
        let mut o = SquadObservations::default();
        apply(&mut o, 1, vec![count(1,5,1), count(1,5,0), count(1,6,0)]);
        assert!(!o.cleared(1, &[5,6]), "zero-seeded or unseen members hold");
        apply(&mut o, 1, vec![count(2,6,1), count(2,6,0), SquadCount { kind: 2, ..count(1,6,1) }]);
        assert!(!o.cleared(1, &[5,6]), "other groups/kinds cannot admit a member");
        apply(&mut o, 1, vec![count(1,6,1), count(1,6,-1), count(1,6,0)]);
        assert!(!o.cleared(1, &[5,6]), "invalid counts invalidate admission");
        apply(&mut o, 1, vec![count(1,6,2), count(1,6,0), count(1,99,1)]);
        assert!(o.cleared(1, &[5,6]), "unrelated squads are outside the authored cohort");
        assert!(!o.cleared(1, &[]));
        o.set_ready(false);
        assert!(!o.cleared(1, &[5,6]), "pending/error decoder status holds");
    }

    #[test]
    fn generation_and_epoch_reset_admission_and_ignore_queued_old_results() {
        let mut o = SquadObservations::default();
        apply(&mut o, 1, vec![count(1,5,1), count(1,5,0)]);
        assert!(o.cleared(1, &[5]));
        apply(&mut o, 2, vec![count(1,5,0)]);
        assert!(!o.cleared(1, &[5]), "new generation cannot reuse alive history");
        apply(&mut o, 2, vec![count(1,5,1), count(1,5,0)]);
        let old = o.epoch();
        o.reset();
        o.apply(SenseUpdate { epoch: old, generation: 2, counts: vec![count(1,5,1), count(1,5,0)], squads: vec![], player_rows: vec![] });
        o.set_ready(true);
        assert!(!o.cleared(1, &[5]), "stale async result cannot revive old evidence");
        let independent = SquadObservations::default();
        assert!(!independent.cleared(1, &[5]));
    }

    fn fake_worker() -> (SenseWorker, Receiver<Vec<u8>>, SyncSender<Result<SenseUpdate, String>>) {
        let (tx, rx) = sync_channel(1);
        let (otx, out) = sync_channel(4);
        (SenseWorker { epoch: 7, tx, out, pending: 0, failed: false }, rx, otx)
    }

    #[test]
    fn worker_backlog_and_any_lost_or_refused_delta_hold_the_gate() {
        let (mut w, rx, otx) = fake_worker();
        w.submit(&[1]);
        assert!(!w.ready());
        assert_eq!(rx.try_recv().unwrap(), vec![1]);
        otx.send(Ok(SenseUpdate { epoch: 7, generation: 1, counts: vec![], squads: vec![], player_rows: vec![] })).unwrap();
        assert_eq!(w.drain().len(), 1);
        assert!(w.ready());
        w.submit(&[2]);
        w.submit(&[3]); // bounded input queue is full: do not trust partial baseline
        assert!(!w.ready());
        assert!(w.drain().is_empty());
        let (mut w, _rx, otx) = fake_worker();
        otx.send(Err("refused delta".into())).unwrap();
        assert!(w.drain().is_empty());
        assert!(!w.ready());
        let (mut w, _rx, otx) = fake_worker();
        drop(otx);
        w.drain();
        assert!(!w.ready(), "dead worker cannot look caught up");
    }

    #[test]
    fn failure_report_carries_the_payload_bytes_bounded() {
        let r = failure_report("guest fault: boom", &[0x80, 0x0a, 0xff]);
        assert_eq!(r, "guest fault: boom [udt 6 payload, 3 bytes: 800aff]");
        let long = failure_report("x", &vec![0xab; 600]);
        assert!(long.contains("600 bytes") && long.ends_with("...]"));
        assert_eq!(long.matches("ab").count(), 512);
    }

    #[test]
    fn changed_count_bytes_are_required_not_a_zero_seed_or_wrong_kind() {
        use d1_oracle::sensor_sense::{SenseEntry, SenseFrame, SenseName};
        let entry = |kind, live: i32, changed_offsets| {
            let mut image = vec![0; 160];
            image[12..16].copy_from_slice(&live.to_le_bytes());
            SenseEntry { name: SenseName { group: 1, kind, index: 5 }, tag: SQUAD_B_TAG,
                revision: 0, body_bits: 1, reused_observation: false, changed_offsets, image }
        };
        let f = SenseFrame { initial_flag: true, generation: 1, padding_bits: 0,
            entries: vec![entry(1,0,vec![]), entry(2,1,vec![12]), entry(1,1,vec![12])] };
        assert_eq!(squad_counts(&f), vec![count(1,5,1)]);
    }

    #[test]
    fn native_sense_decoder_is_opt_in_and_matches_oracle_parity() {
        // Explicit opt-in: default (unset) stays off.
        if std::env::var_os("D1_AH_SENSE_NATIVE").is_none() {
            assert!(!native_sense_enabled());
        }
        if !std::env::var_os("D1_EBOOT").is_some_and(|p| std::path::Path::new(&p).is_file()) {
            eprintln!("SKIP: set D1_EBOOT to the owned 56578 executable for oracle parity check");
            return;
        }
        let rsat = d1_rsat::schemas().expect("56578 schemas");
        let schemas: HashMap<u8, u32> = [(1u8, SQUAD_B_TAG)].into_iter().collect();
        let build_frame = |initial: bool, generation: u8, live: i32, rev: u32| -> Vec<u8> {
            let mut name_img = vec![0u8; rsat.get(d1_rsat::sensor::TAG_NAME_REF).unwrap().struct_size as usize];
            name_img[0..4].copy_from_slice(&0x062D_D95Du32.to_le_bytes());
            name_img[4] = 1;
            name_img[6..8].copy_from_slice(&5i16.to_le_bytes());
            let enc_name = d1_rsat::Encoder::new(rsat).encode(d1_rsat::sensor::TAG_NAME_REF, &name_img).unwrap();

            let mut squad_img = vec![0u8; rsat.get(SQUAD_B_TAG).unwrap().struct_size as usize];
            squad_img[LIVE_COUNT_AT..LIVE_COUNT_AT + 4].copy_from_slice(&live.to_le_bytes());
            let enc_body = d1_rsat::Encoder::new(rsat).encode_replicated(SQUAD_B_TAG, &squad_img).unwrap();

            let mut w = d1_rsat::bits::BitWriter::new();
            w.write_bit(initial);
            w.write(u64::from(generation), 8);
            w.write_bit(false);
            w.write_bit(true);
            w.append(&enc_name.payload, enc_name.bits);
            w.append(&enc_body.payload, enc_body.bits);
            w.write(u64::from(rev), 32);
            w.write_bit(false);
            w.finish().1
        };

        let f1 = build_frame(true, 1, 3, 10);
        let f2 = build_frame(false, 1, 0, 11);

        let mut oracle = WorkerDecoder::Oracle(d1_oracle::sensor_sense::SenseDecoder::new(schemas.clone()).unwrap());
        let mut native = WorkerDecoder::Native {
            schemas,
            codec: HybridSenseCodec::new(rsat),
            observations: d1_rsat::sensor_sense::Observations::default(),
        };

        for (step, payload) in [("initial", &f1), ("delta", &f2)] {
            let o = oracle.decode(payload).expect("oracle decode");
            let n = native.decode(payload).expect("native decode");
            assert_eq!(n.initial_flag, o.initial_flag, "{step}: initial_flag");
            assert_eq!(n.generation, o.generation, "{step}: generation");
            assert_eq!(n.padding_bits, o.padding_bits, "{step}: padding_bits");
            assert_eq!(n.entries.len(), o.entries.len(), "{step}: entries.len");
            for (ne, oe) in n.entries.iter().zip(&o.entries) {
                assert_eq!(ne.name, oe.name, "{step}: name");
                assert_eq!(ne.tag, oe.tag, "{step}: tag");
                assert_eq!(ne.revision, oe.revision, "{step}: revision");
                assert_eq!(ne.body_bits, oe.body_bits, "{step}: body_bits");
                assert_eq!(ne.reused_observation, oe.reused_observation, "{step}: reused_observation");
                assert_eq!(ne.changed_offsets, oe.changed_offsets, "{step}: changed_offsets");
                assert_eq!(ne.image, oe.image, "{step}: image bytes");
            }
        }
    }
}
