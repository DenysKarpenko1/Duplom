"""Аналіз чутливості комбінованого методу (core/sensitivity.py)."""
import pytest

from app.core import attack_tree as at
from app.core.combined import Measure, assess
from app.core.sensitivity import (VARIANTS, ScenarioInput, analyze, evaluate, level_of,
                                  measure_elasticities, monotonicity_violations, monte_carlo,
                                  one_at_a_time, scenario_elasticities, variant_risk_fn)


def _crm_tree():
    # приклад з підрозділу 2.8: (фішинг OR підбір пароля) AND вхід без MFA
    return at.AttackNode("Компрометація CRM", gate="AND", children=[
        at.AttackNode("Викрадення пароля", gate="OR", children=[
            at.AttackNode("Фішинг", probability=0.3, vulnerability_id=1),
            at.AttackNode("Підбір пароля", probability=0.275, vulnerability_id=2)]),
        at.AttackNode("Вхід без MFA", probability=0.844, vulnerability_id=3)])


def _scenarios():
    measures = [Measure("Навчання", 0.5, {1}), Measure("Парольна політика", 0.6, {2}),
                Measure("VPN з MFA", 0.85, {3}), Measure("Запланований", 0.9, {3}, False)]
    rce = at.AttackNode("RCE", gate="AND", children=[
        at.AttackNode("Сканування", probability=0.95),
        at.AttackNode("Експлуатація", probability=0.9, vulnerability_id=4)])
    return [
        ScenarioInput(1, "CRM", _crm_tree(), 5.0, measures, 4, 5),
        ScenarioInput(2, "RCE", rce, 5.0, [Measure("Оновлення", 0.8, {4})], 5, 5),
        ScenarioInput(3, "Wi-Fi", at.AttackNode("Wi-Fi", probability=0.6), 3.0, [], 3, 3),
        ScenarioInput(4, "Пожежа", at.AttackNode("Пожежа", probability=0.03), 4.0, [], 1, 4),
    ]


def test_evaluate_matches_combined_method():
    sc = _scenarios()[0]
    e = evaluate(sc)
    r = assess(sc.tree, sc.impact, sc.measures)
    assert e.likelihood == pytest.approx(r.likelihood)
    assert e.residual_likelihood == pytest.approx(r.residual_likelihood)
    assert (e.score, e.residual) == (r.inherent.score, r.residual.score)
    assert e.score == pytest.approx(11.03, abs=0.01)  # формула (2.27)


def test_perturbation_is_clipped():
    sc = _scenarios()[1]
    assert evaluate(sc, leaf_factor=2.0).likelihood == pytest.approx(1.0)
    assert evaluate(sc, eff_factor=2.0).residual_likelihood == pytest.approx(0.0)


def test_one_at_a_time_baseline_and_monotonicity():
    rows = one_at_a_time(_scenarios(), "leaves")
    base = next(r for r in rows if r["factor"] == 1.0)
    assert base["mean_abs_change"] == 0 and base["level_changed"] == 0 and base["spearman"] == 1
    means = [r["mean_score"] for r in rows]
    assert means == sorted(means)  # більші ймовірності кроків -> не менший ризик

    eff = one_at_a_time(_scenarios(), "effectiveness")
    assert all(r["mean_score"] == eff[0]["mean_score"] for r in eff)  # поточний ризик не змінюється
    residuals = [r["mean_residual"] for r in eff]
    assert residuals == sorted(residuals, reverse=True)
    assert "matrix_mean_residual" in eff[0]
    with pytest.raises(ValueError):
        one_at_a_time(_scenarios(), "impact")


def test_elasticities():
    rows = {r["name"]: r for r in scenario_elasticities(_scenarios())}
    assert rows["CRM"]["elasticity_likelihood"] > 0
    assert rows["CRM"]["top_leaf"] in {"Фішинг", "Вхід без MFA", "Підбір пароля"}
    # для помірного впливу база правил NIST дає «плато»: зміна L не змінює ризик
    assert rows["Wi-Fi"]["elasticity_likelihood"] == 0
    measures = measure_elasticities(_scenarios())
    assert {m["name"] for m in measures} == {"Навчання", "Парольна політика", "VPN з MFA",
                                             "Оновлення"}
    assert all(m["elasticity"] <= 0 for m in measures)  # ефективніший захід -> менший R′


def test_monte_carlo_is_reproducible():
    a = monte_carlo(_scenarios(), spread=0.2, runs=30, seed=7)
    b = monte_carlo(_scenarios(), spread=0.2, runs=30, seed=7)
    assert a == b
    s = a["summary"]
    assert 0 <= s["mean_level_stability"] <= 1 and -1 <= s["spearman_mean"] <= 1
    for row in a["scenarios"]:
        assert row["p05"] - 0.01 <= row["mean"] <= row["p95"] + 0.01
    with pytest.raises(ValueError):
        monte_carlo(_scenarios(), spread=1.5)


def test_fuzzy_variants():
    fns = {v.key: variant_risk_fn(v) for v in VARIANTS}
    assert fns["base"](0.416, 5) == pytest.approx(11.03, abs=0.01)
    # базовий варіант монотонний, класичний Мамдані (min + зрізання) — ні
    assert monotonicity_violations(fns["base"], 41, 17)["violations"] == 0
    assert monotonicity_violations(fns["min_clip"])["violations"] > 0
    # трапеції з широким ядром дають «плато»: різні ймовірності — однаковий бал
    assert fns["trap"](0.3, 5) == fns["trap"](0.6, 5)
    assert fns["base"](0.3, 5) < fns["base"](0.6, 5)


def test_analyze_structure():
    result = analyze(_scenarios(), runs=20)
    assert result["scenarios"] == 4
    assert {r["key"] for r in result["variants"]} == {v.key for v in VARIANTS}
    base = next(r for r in result["variants"] if r["key"] == "base")
    assert base["nodes_exact"] and base["level_agreement"] == 1
    uniform = next(r for r in result["variants"] if r["key"] == "uniform_out")
    assert not uniform["nodes_exact"]
    assert analyze([]) == {"scenarios": 0}
    assert level_of(4.0) == "Низький" and level_of(14.01) == "Критичний"
