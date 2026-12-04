"""Аналіз чутливості комбінованого методу до вхідних параметрів і параметрів моделі.

Досліджується, наскільки оцінки ризику стійкі до неточності експертних даних:
  * імовірностей успіху кроків атаки (листків дерев) p_i;
  * ефективності заходів захисту ε_j;
  * параметрів нечіткої моделі (функцій належності, операцій висновку).

Методи:
  1. Локальний аналіз «по одному фактору» (OAT): усі p_i (або всі ε_j) множаться
     на спільний коефіцієнт k ∈ [0,7; 1,3], решта даних незмінна; фіксуються середній
     бал, частка сценаріїв зі зміною рівня, рангова кореляція з базовим порядком.
  2. Еластичності: відносна зміна балу на відносну зміну входу
         e = (ΔR / R) / (Δx / x)
     за центральною різницею ±δ — для ймовірності сценарію L, для кожного листка
     (найвпливовіший крок атаки) та для ефективності кожного заходу.
  3. Метод Монте-Карло: кожне p_i та кожне ε_j незалежно множиться на випадковий
     коефіцієнт U(1 − s, 1 + s); за серією прогонів оцінюються інтервали балу
     сценаріїв і стійкість їхніх рівнів та порядку.
  4. Варіанти нечіткої моделі: базовий (добуток, імплікація Ларсена, трикутники)
     порівнюється з альтернативами, які розглядалися під час вибору параметрів.

Модуль не залежить від БД і вебфреймворку: на вхід подаються дерева атак,
вплив і заходи кожного сценарію.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from statistics import mean, pstdev
from typing import Callable

import numpy as np
import skfuzzy as fuzz
from scipy import stats

from . import attack_tree as at
from .combined import Measure, leaf_reduction, matrix_residual
from .comparison import LEVEL_ORDER, normalized_entropy, tie_ratio, top_overlap
from .fuzzy import (IMPACT_CURVES, LEVELS, LIKELIHOOD_CURVES, NIST_RISK_MATRIX, RISK_CURVES,
                    X_LIKELIHOOD, X_RISK, centroid, infer, impact_membership)

DEFAULT_FACTORS = (0.7, 0.8, 0.9, 1.0, 1.1, 1.2, 1.3)
LEVEL_BOUNDS = ((4, "Низький"), (9, "Середній"), (14, "Високий"), (25, "Критичний"))


def level_of(score: float) -> str:
    """Рівень ризику системи за балом (ті самі межі, що й у risk_levels)."""
    s = round(score, 2)
    for upper, name in LEVEL_BOUNDS:
        if s <= upper:
            return name
    return LEVEL_BOUNDS[-1][1]


@dataclass
class ScenarioInput:
    """Вхідні дані одного сценарію для аналізу чутливості."""

    id: int
    name: str
    tree: at.AttackNode
    impact: float
    measures: list[Measure]
    matrix_probability: int | None = None  # P та I базової матричної моделі
    matrix_impact: int | None = None
    leaves: list[at.AttackNode] = field(init=False)

    def __post_init__(self):
        self.leaves = _leaves(self.tree)


def _leaves(node: at.AttackNode) -> list[at.AttackNode]:
    if node.gate is at.Gate.LEAF:
        return [node]
    return [leaf for c in node.children for leaf in _leaves(c)]


# ---------------------------------------------------------------------------
# Швидке обчислення дерева: ймовірності листків передаються явно (за порядком обходу)
# ---------------------------------------------------------------------------
def tree_probability(node: at.AttackNode, leaf_p: dict[int, float]) -> float:
    """P(кореня) за ймовірностями листків leaf_p[id(листка)] — формули (2.5), (2.6)."""
    if node.gate is at.Gate.LEAF:
        return leaf_p[id(node)]
    return at.combine(node.gate, [tree_probability(c, leaf_p) for c in node.children])


def _clip(x: float) -> float:
    return min(1.0, max(0.0, x))


@dataclass
class Evaluation:
    likelihood: float
    residual_likelihood: float
    score: float
    residual: float


def evaluate(sc: ScenarioInput, leaf_factor: Callable[[at.AttackNode], float] | float = 1.0,
             eff_factor: Callable[[Measure], float] | float = 1.0,
             risk_fn: Callable[[float, float], float] | None = None) -> Evaluation:
    """Поточний і залишковий ризик сценарію за збурених вхідних даних.

    leaf_factor — множник імовірності листка (число або функція від листка);
    eff_factor  — множник ефективності заходу (число або функція від заходу);
    результати обрізаються до [0, 1].
    """
    lf = leaf_factor if callable(leaf_factor) else (lambda _leaf, k=leaf_factor: k)
    ef = eff_factor if callable(eff_factor) else (lambda _m, k=eff_factor: k)
    risk = risk_fn or (lambda p, i: infer(p, i).score)

    measures = [Measure(m.name, _clip(m.effectiveness * ef(m)), m.vulnerability_ids,
                        m.implemented) for m in sc.measures]
    reduction = leaf_reduction(measures)
    base = {id(leaf): _clip(leaf.probability * lf(leaf)) for leaf in sc.leaves}
    resid = {id(leaf): base[id(leaf)] * reduction.get(leaf.vulnerability_id, 1.0)
             for leaf in sc.leaves}
    p = tree_probability(sc.tree, base)
    p_res = tree_probability(sc.tree, resid)
    return Evaluation(p, p_res, risk(p, sc.impact), risk(p_res, sc.impact))


def _spearman(a: list[float], b: list[float]) -> float | None:
    if len(a) < 3 or len(set(a)) < 2 or len(set(b)) < 2:
        return None
    return round(float(stats.spearmanr(a, b).statistic), 4)


def _share(flags) -> float:
    flags = list(flags)
    return round(sum(flags) / len(flags), 4) if flags else 0.0


# ---------------------------------------------------------------------------
# 1. Аналіз «по одному фактору»
# ---------------------------------------------------------------------------
def one_at_a_time(scenarios: list[ScenarioInput], target: str,
                  factors: tuple[float, ...] = DEFAULT_FACTORS) -> list[dict]:
    """Масштабування всіх імовірностей листків (target="leaves") або всіх
    ефективностей заходів (target="effectiveness") спільним коефіцієнтом k."""
    if target not in ("leaves", "effectiveness"):
        raise ValueError("target: leaves | effectiveness")
    base = [evaluate(s) for s in scenarios]
    b_score = [e.score for e in base]
    b_res = [e.residual for e in base]
    rows = []
    for k in factors:
        ev = [evaluate(s, leaf_factor=k) if target == "leaves" else evaluate(s, eff_factor=k)
              for s in scenarios]
        score = [e.score for e in ev]
        res = [e.residual for e in ev]
        reductions = [(e.score - e.residual) / e.score for e in ev if e.score > 0]
        row = {
            "factor": k,
            "mean_score": round(mean(score), 3),
            "mean_residual": round(mean(res), 3),
            "mean_abs_change": round(mean(abs(x - y) for x, y in zip(score, b_score)), 3),
            "mean_abs_residual_change": round(mean(abs(x - y) for x, y in zip(res, b_res)), 3),
            "level_changed": _share(level_of(x) != level_of(y) for x, y in zip(score, b_score)),
            "residual_level_changed": _share(level_of(x) != level_of(y)
                                             for x, y in zip(res, b_res)),
            "spearman": _spearman(b_score, score),
            "residual_spearman": _spearman(b_res, res),
            "top10_overlap": round(top_overlap(b_score, score, 10), 4),
            "mean_reduction": round(mean(reductions), 4) if reductions else 0.0,
        }
        if target == "effectiveness":
            row.update(_matrix_effectiveness(scenarios, k))
        rows.append(row)
    return rows


def _matrix_effectiveness(scenarios: list[ScenarioInput], k: float) -> dict:
    """Залишковий ризик базової матричної моделі за ефективностей, помножених на k."""
    base, scaled = [], []
    for s in scenarios:
        if s.matrix_probability is None:
            continue
        effs = [m.effectiveness for m in s.measures if m.implemented]
        base.append(matrix_residual(s.matrix_probability, s.matrix_impact, effs)[1])
        scaled.append(matrix_residual(s.matrix_probability, s.matrix_impact,
                                      [_clip(e * k) for e in effs])[1])
    if not base:
        return {}
    return {"matrix_mean_residual": round(mean(scaled), 3),
            "matrix_residual_level_changed": _share(level_of(x) != level_of(y)
                                                    for x, y in zip(scaled, base))}


# ---------------------------------------------------------------------------
# 2. Еластичності
# ---------------------------------------------------------------------------
def _elasticity(r_minus: float, r_plus: float, r0: float, delta: float) -> float:
    if r0 <= 0:
        return 0.0
    return (r_plus - r_minus) / (2 * delta * r0)


def scenario_elasticities(scenarios: list[ScenarioInput], delta: float = 0.1) -> list[dict]:
    """Для кожного сценарію: еластичність балу за ймовірністю сценарію L та
    найвпливовіший крок атаки (листок з найбільшою еластичністю)."""
    rows = []
    for s in scenarios:
        e0 = evaluate(s)
        r = lambda p: infer(_clip(p), s.impact).score  # noqa: E731
        el_l = _elasticity(r(e0.likelihood * (1 - delta)), r(e0.likelihood * (1 + delta)),
                           e0.score, delta)
        leaf_el = []
        for leaf in s.leaves:
            lo = evaluate(s, leaf_factor=lambda x, t=leaf: 1 - delta if x is t else 1.0).score
            hi = evaluate(s, leaf_factor=lambda x, t=leaf: 1 + delta if x is t else 1.0).score
            leaf_el.append((leaf.name, _elasticity(lo, hi, e0.score, delta)))
        top_name, top_el = max(leaf_el, key=lambda x: (x[1], x[0]))
        rows.append({"id": s.id, "name": s.name, "likelihood": round(e0.likelihood, 4),
                     "score": e0.score, "level": level_of(e0.score),
                     "elasticity_likelihood": round(el_l, 3),
                     "leaves": len(s.leaves), "top_leaf": top_name,
                     "top_leaf_elasticity": round(top_el, 3)})
    return rows


def measure_elasticities(scenarios: list[ScenarioInput], delta: float = 0.1) -> list[dict]:
    """Чутливість залишкового ризику до ефективності кожного впровадженого заходу:
    зміна суми R′ сценаріїв, до яких застосовано захід, при зміні ε_j на ±δ·ε_j,
    та еластичність цієї суми за ε_j."""
    names = sorted({m.name for s in scenarios for m in s.measures if m.implemented})
    rows = []
    for name in names:
        affected = [s for s in scenarios if any(m.name == name and m.implemented
                                                for m in s.measures)]
        eff = next(m.effectiveness for s in affected for m in s.measures if m.name == name)
        tot = {}
        for sign in (-1, 1):
            k = 1 + sign * delta
            tot[sign] = sum(evaluate(s, eff_factor=lambda m, k=k: k if m.name == name else 1.0)
                            .residual for s in affected)
        base_aff = sum(evaluate(s).residual for s in affected)
        rows.append({
            "name": name, "effectiveness": eff, "scenarios": len(affected),
            "residual_change_minus": round(tot[-1] - base_aff, 3),
            "residual_change_plus": round(tot[1] - base_aff, 3),
            "elasticity": round(_elasticity(tot[-1], tot[1], base_aff, delta), 4),
        })
    rows.sort(key=lambda r: r["elasticity"])
    return rows


# ---------------------------------------------------------------------------
# 3. Монте-Карло
# ---------------------------------------------------------------------------
def monte_carlo(scenarios: list[ScenarioInput], spread: float = 0.2, runs: int = 200,
                seed: int = 2026, top_n: int = 10) -> dict:
    """Одночасне випадкове збурення всіх p_i та ε_j множником U(1 − s, 1 + s)."""
    if not 0 < spread < 1:
        raise ValueError("spread має лежати в (0, 1)")
    rng = random.Random(seed)
    base = [evaluate(s) for s in scenarios]
    b_score = [e.score for e in base]
    b_res = [e.residual for e in base]
    measure_names = sorted({m.name for s in scenarios for m in s.measures})
    n = len(scenarios)
    scores = [[] for _ in range(n)]
    residuals = [[] for _ in range(n)]
    rho, rho_res, overlap, entropy, ties = [], [], [], [], []

    for _ in range(runs):
        leaf_k = {id(leaf): rng.uniform(1 - spread, 1 + spread)
                  for s in scenarios for leaf in s.leaves}
        eff_k = {name: rng.uniform(1 - spread, 1 + spread) for name in measure_names}
        ev = [evaluate(s, leaf_factor=lambda leaf: leaf_k[id(leaf)],
                       eff_factor=lambda m: eff_k[m.name]) for s in scenarios]
        run_scores = [e.score for e in ev]
        for i, e in enumerate(ev):
            scores[i].append(e.score)
            residuals[i].append(e.residual)
        rho.append(_spearman(b_score, run_scores) or 0.0)
        rho_res.append(_spearman(b_res, [e.residual for e in ev]) or 0.0)
        overlap.append(top_overlap(b_score, run_scores, top_n))
        entropy.append(normalized_entropy([level_of(x) for x in run_scores]))
        ties.append(tie_ratio(run_scores))

    per_scenario = []
    for i, s in enumerate(scenarios):
        xs, rs = np.array(scores[i]), np.array(residuals[i])
        per_scenario.append({
            "id": s.id, "name": s.name, "score": b_score[i], "level": level_of(b_score[i]),
            "mean": round(float(xs.mean()), 3), "std": round(float(xs.std()), 3),
            "p05": round(float(np.percentile(xs, 5)), 3),
            "p95": round(float(np.percentile(xs, 95)), 3),
            "level_stability": _share(level_of(x) == level_of(b_score[i]) for x in xs),
            "residual": b_res[i], "residual_p05": round(float(np.percentile(rs, 5)), 3),
            "residual_p95": round(float(np.percentile(rs, 95)), 3),
            "residual_level_stability": _share(level_of(x) == level_of(b_res[i]) for x in rs),
        })
    stab = [r["level_stability"] for r in per_scenario]
    stab_res = [r["residual_level_stability"] for r in per_scenario]
    return {
        "spread": spread, "runs": runs, "seed": seed, "top_n": top_n,
        "summary": {
            "mean_std": round(mean(r["std"] for r in per_scenario), 3),
            "mean_rel_interval": round(mean((r["p95"] - r["p05"]) / r["score"]
                                            for r in per_scenario if r["score"] > 0), 4),
            "mean_level_stability": round(mean(stab), 4),
            "stable_scenarios": sum(x >= 0.9 for x in stab),
            "mean_residual_level_stability": round(mean(stab_res), 4),
            "stable_residual_scenarios": sum(x >= 0.9 for x in stab_res),
            "spearman_mean": round(mean(rho), 4), "spearman_min": round(min(rho), 4),
            "residual_spearman_mean": round(mean(rho_res), 4),
            "top_overlap_mean": round(mean(overlap), 4),
            "entropy_mean": round(mean(entropy), 4), "entropy_std": round(pstdev(entropy), 4),
            "tie_ratio_mean": round(mean(ties), 5),
        },
        "scenarios": per_scenario,
    }


# ---------------------------------------------------------------------------
# 4. Варіанти нечіткої моделі (обґрунтування параметрів)
# ---------------------------------------------------------------------------
# Трапеції з ядрами приблизно за інтервалами NIST (перша версія моделі; відхилена через «плато»)
TRAPEZOID_LIKELIHOOD_MF = {
    LEVELS[0]: [0.00, 0.00, 0.03, 0.06],
    LEVELS[1]: [0.03, 0.06, 0.18, 0.24],
    LEVELS[2]: [0.18, 0.24, 0.76, 0.82],
    LEVELS[3]: [0.76, 0.82, 0.93, 0.98],
    LEVELS[4]: [0.93, 0.98, 1.00, 1.00],
}


def _trap_likelihood_curves() -> dict:
    return {lvl: fuzz.trapmf(X_LIKELIHOOD, prm) for lvl, prm in TRAPEZOID_LIKELIHOOD_MF.items()}


def _uniform_risk_curves() -> dict:
    """Рівномірні трикутні терми виходу з вершинами 0; 6,25; 12,5; 18,75; 25."""
    peaks = np.linspace(0.0, 25.0, 5)
    step = peaks[1] - peaks[0]
    return {lvl: fuzz.trimf(X_RISK, [max(0.0, c - step), c, min(25.0, c + step)])
            for lvl, c in zip(LEVELS, peaks)}


RISK_CENTROIDS = {lvl: centroid(X_RISK, curve) for lvl, curve in RISK_CURVES.items()}


@dataclass(frozen=True)
class FuzzyVariant:
    key: str
    title: str
    tnorm: str = "prod"  # prod | min
    implication: str = "larsen"  # larsen (масштабування) | mamdani (зрізання) | sugeno
    likelihood: str = "tri"  # tri | trap
    output: str = "base"  # base | uniform


VARIANTS = (
    FuzzyVariant("base", "Базовий: добуток, імплікація Ларсена, трикутники"),
    FuzzyVariant("prod_clip", "Добуток і зрізання", implication="mamdani"),
    FuzzyVariant("min_larsen", "Мінімум і імплікація Ларсена", tnorm="min"),
    FuzzyVariant("min_clip", "Мінімум і зрізання (класичний Мамдані)",
                 tnorm="min", implication="mamdani"),
    FuzzyVariant("trap", "Трапеції з ядрами в інтервалах NIST", likelihood="trap"),
    FuzzyVariant("uniform_out", "Рівномірні терми виходу", output="uniform"),
    FuzzyVariant("sugeno", "Такагі – Суґено нульового порядку", implication="sugeno"),
)


def variant_risk_fn(v: FuzzyVariant) -> Callable[[float, float], float]:
    """Функція R(L, I) для варіанта нечіткої моделі."""
    if v.key == "base":
        return lambda p, i: infer(p, i).score
    l_curves = _trap_likelihood_curves() if v.likelihood == "trap" else LIKELIHOOD_CURVES
    r_curves = _uniform_risk_curves() if v.output == "uniform" else RISK_CURVES
    centers = {lvl: centroid(X_RISK, c) for lvl, c in r_curves.items()}
    t = min if v.tnorm == "min" else (lambda a, b: a * b)

    def risk(p: float, impact: float) -> float:
        mu_l = {lvl: float(np.interp(p, X_LIKELIHOOD, c)) for lvl, c in l_curves.items()}
        mu_i = impact_membership(impact)
        act = {lvl: 0.0 for lvl in LEVELS}
        num = den = 0.0
        for l_term, row in NIST_RISK_MATRIX.items():
            for i_term, r_term in zip(LEVELS, row):
                w = t(mu_l[l_term], mu_i[i_term])
                act[r_term] = max(act[r_term], w)
                num += w * centers[r_term]
                den += w
        if v.implication == "sugeno":
            return round(num / den, 2) if den else 0.0
        agg = np.zeros_like(X_RISK)
        for lvl, a in act.items():
            if a > 0:
                shaped = a * r_curves[lvl] if v.implication == "larsen" \
                    else np.fmin(a, r_curves[lvl])
                agg = np.fmax(agg, shaped)
        return round(centroid(X_RISK, agg), 2)

    return risk


def monotonicity_violations(risk: Callable[[float, float], float],
                            n_l: int = 81, n_i: int = 33, tol: float = 0.01) -> dict:
    """Перевірка монотонності R(L, I) на сітці n_l × n_i: кількість і найбільше падіння.

    Бал округлюється до 0,01, тому падіння в межах кроку округлення (tol) не враховуються.
    """
    ls = np.linspace(0, 1, n_l)
    is_ = np.linspace(1, 5, n_i)
    grid = np.array([[risk(float(p), float(i)) for i in is_] for p in ls])
    steps = np.concatenate([(grid[:-1, :] - grid[1:, :]).ravel(),
                            (grid[:, :-1] - grid[:, 1:]).ravel()])
    # найбільше падіння відносно вже досягнутого значення (не лише між сусідніми вузлами)
    drop_l = np.maximum.accumulate(grid, axis=0) - grid
    drop_i = np.maximum.accumulate(grid, axis=1) - grid
    max_drop = float(max(drop_l.max(), drop_i.max()))
    return {"violations": int((steps > tol + 1e-9).sum()),
            "max_drop": round(max_drop, 3) if max_drop > tol + 1e-9 else 0.0}


def model_variants(scenarios: list[ScenarioInput], check_monotonicity: bool = True) -> list[dict]:
    """Порівняння варіантів нечіткої моделі з базовим на тих самих сценаріях."""
    results = {}
    for v in VARIANTS:
        fn = variant_risk_fn(v)
        ev = [evaluate(s, risk_fn=fn) for s in scenarios]
        results[v.key] = (v, fn, ev)
    _, _, base = results["base"]
    b_score = [e.score for e in base]
    rows = []
    for key, (v, fn, ev) in results.items():
        score = [e.score for e in ev]
        res = [e.residual for e in ev]
        no_effect = _measures_without_effect(scenarios, fn)
        row = {
            "key": key, "title": v.title,
            "mean_score": round(mean(score), 3),
            "mean_abs_diff": round(mean(abs(x - y) for x, y in zip(score, b_score)), 3),
            "max_abs_diff": round(max(abs(x - y) for x, y in zip(score, b_score)), 3),
            "level_agreement": _share(level_of(x) == level_of(y) for x, y in zip(score, b_score)),
            "spearman": _spearman(b_score, score),
            "distinct_scores": len({round(x, 2) for x in score}),
            "tie_ratio": round(tie_ratio(score), 4),
            "entropy": round(normalized_entropy([level_of(x) for x in score]), 4),
            "mean_reduction": round(mean((e.score - e.residual) / e.score
                                         for e in ev if e.score > 0), 4),
            "mean_residual": round(mean(res), 3),
            "measures_without_effect": no_effect,
            "nodes_exact": _nodes_exact(fn),
        }
        if check_monotonicity:
            row.update(monotonicity_violations(fn))
        rows.append(row)
    return rows


def _nodes_exact(fn: Callable[[float, float], float]) -> bool:
    """Чи відтворює варіант центри ваги термів матриці NIST у вузлових точках."""
    reps = (0.02, 0.125, 0.5, 0.875, 0.98)
    for li, l_term in enumerate(LEVELS):
        for ii, i_term in enumerate(LEVELS):
            want = RISK_CENTROIDS[NIST_RISK_MATRIX[l_term][ii]]
            if abs(fn(reps[li], ii + 1) - want) > 0.05:
                return False
    return True


def _measures_without_effect(scenarios: list[ScenarioInput],
                             fn: Callable[[float, float], float]) -> int:
    """Скільки заходів, впроваджених поодинці, не знижують ризик жодного сценарію."""
    names = sorted({m.name for s in scenarios for m in s.measures})
    count = 0
    for name in names:
        total = 0.0
        for s in scenarios:
            if not any(m.name == name for m in s.measures):
                continue
            only = ScenarioInput(s.id, s.name, s.tree, s.impact,
                                 [Measure(m.name, m.effectiveness, m.vulnerability_ids,
                                          m.name == name) for m in s.measures])
            e = evaluate(only, risk_fn=fn)
            total += e.score - e.residual
        if total <= 1e-9:
            count += 1
    return count


def analyze(scenarios: list[ScenarioInput], spread: float = 0.2, runs: int = 200,
            seed: int = 2026, delta: float = 0.1, variants: bool = True) -> dict:
    """Повний аналіз чутливості для сторінки системи та розділу 4 роботи."""
    if not scenarios:
        return {"scenarios": 0}
    return {
        "scenarios": len(scenarios),
        "levels": list(LEVEL_ORDER),
        "oat": {"leaves": one_at_a_time(scenarios, "leaves"),
                "effectiveness": one_at_a_time(scenarios, "effectiveness")},
        "elasticity": {"delta": delta, "scenarios": scenario_elasticities(scenarios, delta),
                       "measures": measure_elasticities(scenarios, delta)},
        "monte_carlo": monte_carlo(scenarios, spread=spread, runs=runs, seed=seed),
        "variants": model_variants(scenarios) if variants else [],
    }


__all__ = ["ScenarioInput", "analyze", "evaluate", "level_of", "monte_carlo",
           "one_at_a_time", "scenario_elasticities", "measure_elasticities", "model_variants",
           "variant_risk_fn", "VARIANTS", "monotonicity_violations"]
