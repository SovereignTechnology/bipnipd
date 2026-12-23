//! Fuzz tests of the amount math: bonds, the node's share of a slashed bond, fiat to sats and the
//! dev fee. The functions compute with floats; these tests hold them to exact integer math. The
//! numbers come from a fixed seed, so a failure repeats.

use crate::app::bond::math::{compute_bond_amount, compute_node_share};
use crate::config::AntiAbuseBondSettings;
use crate::util::{calculate_dev_fee, fiat_to_sats};

const RUNS: usize = 50_000;
/// 1,000 BTC, far above any order: up to here the floats are off by less than a thousandth of a sat.
const MAX_SATS: i64 = 100_000_000_000;
const SUPPLY_SATS: i64 = 2_100_000_000_000_000;

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// From 0 to `max`, as often small as large.
    fn amount(&mut self, max: i64) -> i64 {
        let bits = u64::from(64 - max.leading_zeros());
        let shift = 64 - bits + self.next() % bits;
        ((self.next() >> shift) as i64).min(max)
    }

    /// A part from 0 to 1, as a float and in basis points.
    fn part(&mut self) -> (f64, i64) {
        let basis_points = (self.next() % 10_001) as i64;
        (basis_points as f64 / 10_000.0, basis_points)
    }
}

/// Whether `sats` is `amount * num / den` rounded to the nearest sat. Within a thousandth of a sat
/// of the middle, a float may fall on either side.
fn is_nearest(sats: i64, amount: i64, num: i64, den: i64) -> bool {
    let off = i128::from(sats) * i128::from(den) - i128::from(amount) * i128::from(num);
    off.abs() * 1_000 <= i128::from(den) * 501
}

#[test]
fn a_bond_is_the_percentage_or_the_floor() {
    let bond = |order, amount_pct, base_amount_sats| {
        let cfg = AntiAbuseBondSettings {
            enabled: true,
            amount_pct,
            base_amount_sats,
            ..Default::default()
        };
        compute_bond_amount(order, &cfg)
    };
    let mut rng = Rng(0x0b0a_d5a7_0571);
    for _ in 0..RUNS {
        let (order, floor) = (rng.amount(MAX_SATS), rng.amount(MAX_SATS));
        let (pct, basis_points) = rng.part();
        let part = bond(order, pct, 0);
        assert!(
            is_nearest(part, order, basis_points, 10_000),
            "{part} of {order} at {pct}"
        );
        assert_eq!(bond(order, pct, floor), part.max(floor));
        assert!(bond(order + 1, pct, 0) >= part, "{order} at {pct}");
    }
}

/// The node's share is rounded down, so the counterparty never gets less than its part.
#[test]
fn the_nodes_share_is_rounded_down() {
    let mut rng = Rng(0x05ba_2e0f_b0ad);
    for _ in 0..RUNS {
        let bond = rng.amount(MAX_SATS);
        let (pct, basis_points) = rng.part();
        let share = compute_node_share(bond, pct);
        // What rounding down cut off, in 1/10,000 sat. A whole sat if the float fell just below a
        // whole number.
        let cut = i128::from(bond) * i128::from(basis_points) - i128::from(share) * 10_000;
        assert!(
            (0..=10_000).contains(&cut),
            "{share} of {bond} at {pct}: {cut}"
        );
        assert_eq!(compute_node_share(bond, 1.0), bond);
    }
}

#[test]
fn fiat_becomes_the_sats_it_buys() {
    let mut rng = Rng(0xf1a7_5a75);
    let mut checked = 0;
    for _ in 0..RUNS {
        let fiat = rng.amount(1_000_000_000_000);
        // From 1 unit per BTC to far above any currency's rate.
        let price = 1 + rng.amount(1_000_000_000_000);
        let premium = (rng.next() % 201) as i64 - 100;
        if i128::from(fiat) * 100_000_000 / i128::from(price) > i128::from(MAX_SATS) {
            continue;
        }
        checked += 1;
        let sats = fiat_to_sats(fiat, price as f64, premium);
        assert!(
            is_nearest(sats, fiat, 1_000_000 * (100 - premium), price),
            "{sats} for {fiat} at {price}, premium {premium}"
        );
    }
    assert!(checked > RUNS / 2, "only {checked} amounts checked");
}

/// A currency pegged to BTC has 10^8 units per BTC: one unit is one sat, up to the whole supply.
#[test]
fn a_pegged_unit_is_one_sat() {
    let mut rng = Rng(0x2b7c);
    for n in (0..10_000).chain((0..RUNS).map(|_| rng.amount(SUPPLY_SATS))) {
        assert_eq!(fiat_to_sats(n, 100_000_000.0, 0), n);
    }
}

#[test]
fn the_dev_fee_is_its_part_of_the_fee() {
    let mut rng = Rng(0xdeff_ee00);
    for _ in 0..RUNS {
        let fee = rng.amount(MAX_SATS);
        let (pct, basis_points) = rng.part();
        let dev_fee = calculate_dev_fee(fee, pct);
        assert!(
            is_nearest(dev_fee, fee, basis_points, 10_000),
            "{dev_fee} of {fee} at {pct}"
        );
        assert!(dev_fee <= fee, "{dev_fee} of {fee} at {pct}");
    }
}
