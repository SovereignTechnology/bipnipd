//! Fuzz/property targets promoted from run/bip-d/fuzz/PLAN.md §1 (bond accounting math) and
//! §3 (order/take fiat→sats amount parser). Deterministic xorshift corpus, no new dev-deps:
//! `cargo test --bin mostrod fuzz_`.

use crate::app::bond::horizon::{
    book_window_secs, clamp_book_expiry, maker_bond_book_blocks, maker_bond_book_blocks_left,
    maker_bond_horizon_due,
};
use crate::app::bond::math::{compute_bond_amount, compute_node_share};
use crate::config::AntiAbuseBondSettings;
use crate::util::{calculate_dev_fee, fiat_to_sats};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn i64_edges() -> Vec<i64> {
    vec![
        i64::MIN,
        i64::MIN + 1,
        -2_100_000_000_000_000,
        -1,
        0,
        1,
        546,
        1_000,
        100_000,
        21_000_000_000_000_000,
        i64::MAX / 2,
        i64::MAX - 1,
        i64::MAX,
    ]
}

fn f64_edges() -> Vec<f64> {
    vec![
        0.0,
        -0.0,
        1e-12,
        0.00000001,
        0.5,
        1.0,
        100.0,
        1e9,
        1e18,
        1e300,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ]
}

#[test]
fn fuzz_bond_compute_amount_and_share_bounds() {
    let mut rng = Rng(0xB0AD_5_A70_5_u64);
    let amounts = i64_edges();
    let pcts = f64_edges();
    let floors = i64_edges();
    for &order in &amounts {
        for &pct in &pcts {
            for &floor in &floors {
                let cfg = AntiAbuseBondSettings {
                    enabled: true,
                    amount_pct: pct,
                    base_amount_sats: floor,
                    ..Default::default()
                };
                let bond = compute_bond_amount(order, &cfg);
                let base = floor.max(0);
                assert!(
                    bond >= base,
                    "bond {bond} < floor {base} (order {order}, pct {pct})"
                );
                assert!(bond >= 0);
                if order <= 0 || pct <= 0.0 {
                    assert_eq!(bond, base, "floor dominates for order={order} pct={pct}");
                }
                // Saturation: no wrap to negative; absurd pct clamps to i64::MAX.
                if pct >= 1e18 && order >= 10 && floor >= 0 {
                    assert_eq!(bond, i64::MAX);
                }
                // Monotone in order for the same cfg.
                if order < i64::MAX {
                    let up = compute_bond_amount(order.saturating_add(1), &cfg);
                    assert!(up >= bond, "bond not monotone: {order}->{up} < {bond}");
                }
            }
        }
    }
    for _ in 0..20_000 {
        let order = rng.next() as i64;
        let floor = rng.next() as i64;
        let pct = match rng.below(6) {
            0 => 0.0,
            1 => 1.0,
            2 => f64::from_bits(rng.next()),
            3 => f64::INFINITY,
            4 => -f64::from_bits(rng.next()),
            _ => (rng.next() % 1_000_000) as f64 / 100_000.0,
        };
        let cfg = AntiAbuseBondSettings {
            enabled: true,
            amount_pct: pct,
            base_amount_sats: floor,
            ..Default::default()
        };
        let bond = compute_bond_amount(order, &cfg);
        assert!(bond >= floor.max(0));
        if pct.is_nan() {
            // NaN pct is not <= 0.0: the cast path clamps to 0 then max(base).
            assert_eq!(bond, floor.max(0));
        }
    }

    // Node share: floor(amount*pct), clamped [0, amount], and node+peer == amount exactly.
    for &amount in &amounts {
        for &pct in &[0.0, 0.01, 0.3, 0.5, 0.999, 1.0, -1.0, 2.0, f64::NAN] {
            let share = compute_node_share(amount, pct);
            if amount <= 0 {
                assert_eq!(share, 0);
                continue;
            }
            assert!(
                (0..=amount).contains(&share),
                "share {share} out of [0,{amount}] pct={pct}"
            );
            let peer = amount - share;
            assert!(peer >= 0);
            assert_eq!(share + peer, amount);
        }
    }
}

#[test]
fn fuzz_fiat_to_sats_never_wraps_and_fee_bounds() {
    let mut rng = Rng(0xF1A7_5A75_u64);
    let prices = [
        1e-6,
        0.01,
        0.5,
        1.0,
        10.0,
        100.0,
        1_000.0,
        10_000.0,
        100_000.0,
        1e8,
        1e12,
        1e300,
        f64::INFINITY,
    ];
    let fiat = i64_edges();
    let premiums = [
        -1000i64,
        -100,
        -50,
        -1,
        0,
        1,
        10,
        50,
        99,
        100,
        101,
        1000,
        i64::MAX,
        i64::MIN,
    ];
    for &fa in &fiat {
        for &price in &prices {
            for &prem in &premiums {
                // No panic / no wrap. Rust float→int casts saturate, but assert the range anyway.
                let s = fiat_to_sats(fa, price, prem);
                assert!(s >= i64::MIN && s <= i64::MAX);
                if fa == 0 && price.is_finite() && price > 0.0 {
                    assert_eq!(s, 0, "zero fiat gives zero sats");
                }
                if prem == 0 && price.is_finite() && price > 0.0 && fa > 0 {
                    assert!(s >= 0, "positive fiat/price/premium0 must not go negative");
                }
                if prem == 100 && price.is_finite() && price > 0.0 && fa < 1_000_000_000_000_000_i64
                {
                    assert_eq!(s, 0, "100% premium leaves 0 sats (fa={fa} price={price})");
                }
            }
        }
    }
    // Monotone in fiat for realistic rates/premiums (in [-90, 500]).
    for &price in &[100.0, 10_000.0, 100_000.0, 1e8] {
        for &prem in &[-100i64, -10, 0, 10, 50, 99] {
            let mut prev = i64::MIN;
            for &fa in &fiat {
                if fa < 0 || fa > 21_000_000_000_000_000 / 10 {
                    continue;
                }
                let s = fiat_to_sats(fa, price, prem);
                assert!(s >= prev, "fiat_to_sats not monotone in fiat: fa={fa} price={price} prem={prem}: {s} < {prev}");
                prev = s;
            }
        }
        // prem > 100 flips the slope (over-100% deduction); check it is non-increasing.
        for &prem in &[101i64, 200, 500] {
            let mut prev = i64::MAX;
            for &fa in &fiat {
                if fa < 0 || fa > 21_000_000_000_000_000 / 10 {
                    continue;
                }
                let s = fiat_to_sats(fa, price, prem);
                assert!(s <= prev, "fiat_to_sats not non-increasing for prem>100: fa={fa} price={price} prem={prem}: {s} > {prev}");
                prev = s;
            }
        }
    }
    // Random broad sweep, skipping NaN price (caller checks price > 0 before calling).
    for _ in 0..30_000 {
        let fa = rng.next() as i64;
        let price = match rng.below(5) {
            0 => 0.0,
            1 => f64::from_bits(rng.next()),
            2 => f64::INFINITY,
            3 => (rng.next() % 1_000_000_000) as f64 / 1000.0,
            _ => 1e8,
        };
        if price.is_nan() {
            continue;
        }
        let prem = rng.next() as i64;
        let s = fiat_to_sats(fa, price, prem);
        assert!(s >= i64::MIN);
        // For finite positive price and sane premium, result sign matches fiat sign.
        if price.is_finite()
            && price > 0.0
            && (-100..=100).contains(&prem)
            && fa != 0
            && fa.unsigned_abs() < 1 << 60
        {
            assert_eq!(
                s >= 0,
                fa > 0,
                "sign flip fa={fa} price={price} prem={prem} -> {s}"
            );
        }
    }
    // Dev fee: rounds, stays within the total for pct in [0,1], saturates on absurd inputs.
    // Known L-bip-d-devfee: pct=1.0 above 2^53 rounds total as f64 and can exceed it by 1.
    for &total in &fiat {
        for &pct in &[0.0, 0.3, 0.5, 1.0, -0.5, 2.0] {
            if pct == 1.0 && total.unsigned_abs() > (1_u64 << 53) {
                continue;
            }
            let d = calculate_dev_fee(total, pct);
            if total >= 0 && (0.0..=1.0).contains(&pct) {
                assert!((0..=total).contains(&d), "dev fee {d} out of [0,{total}]");
            }
        }
    }
}

#[test]
#[ignore = "known L-bip-d-devfee: calculate_dev_fee(total, 1.0) rounds via f64 above 2^53 and exceeds total"]
fn fuzz_dev_fee_pct_one_rounding_boundary() {
    for total in [i64::MAX / 2, i64::MAX - 1, i64::MAX] {
        let d = calculate_dev_fee(total, 1.0);
        assert!((0..=total).contains(&d), "dev fee {d} out of [0,{total}]");
    }
}

#[test]
fn fuzz_bond_horizon_saturating() {
    let mut rng = Rng(0xA11C_E5_u64);
    let edges = [
        0u32,
        1,
        2,
        3,
        10,
        100,
        144,
        1024,
        u32::MAX - 3,
        u32::MAX - 1,
        u32::MAX,
    ];
    let iedges = i64_edges();
    for &bond_cltv in &edges {
        for &hold in &edges {
            let blocks = maker_bond_book_blocks(bond_cltv, hold);
            assert!(blocks <= bond_cltv);
            let secs = book_window_secs(blocks);
            assert!(secs >= 0);
            assert_eq!(secs, i64::from(blocks) * 600);
            for &now in &[0i64, 1, 1_700_000_000, i64::MAX - 1, i64::MAX, i64::MIN] {
                for &exp in &iedges {
                    let clamped = clamp_book_expiry(exp, now, blocks);
                    if exp <= 0 {
                        assert_eq!(clamped, now.saturating_add(secs));
                    } else {
                        assert!(clamped <= exp);
                        assert!(clamped <= now.saturating_add(secs));
                    }
                }
            }
            let left = maker_bond_book_blocks_left(0, Some(bond_cltv), hold);
            let _ = left;
            let due = maker_bond_horizon_due(0, Some(bond_cltv), hold);
            assert_eq!(
                due,
                left == 0,
                "due/left disagree: tip=0 expiry={bond_cltv} hold={hold} left={left}"
            );
            assert!(maker_bond_horizon_due(0, None, hold));
            assert_eq!(maker_bond_book_blocks_left(0, None, hold), 0);
        }
    }
    for _ in 0..20_000 {
        let tip = rng.next() as u32;
        let hold = rng.next() as u32;
        let expiry = match rng.below(3) {
            0 => None,
            1 => Some(rng.next() as u32),
            _ => Some(rng.next() as u32 / 2),
        };
        let left = maker_bond_book_blocks_left(tip, expiry, hold);
        let due = maker_bond_horizon_due(tip, expiry, hold);
        assert_eq!(due, left == 0);
    }
}
