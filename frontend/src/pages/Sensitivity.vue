<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api'
import { useChart, saveAsImage } from '../composables/useChart'
import { METHODS, fmt, levelByName, pct } from '../levels'
import Panel from '../components/Panel.vue'
import LevelBadge from '../components/LevelBadge.vue'

// Аналіз чутливості комбінованого методу до вхідних даних і параметрів нечіткої моделі
const data = ref(null)
const error = ref('')
const loading = ref(false)
const spread = ref(20) // %, розкид для Монте-Карло
const runs = ref(200)

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await api.get(`/experiments/sensitivity?spread=${spread.value / 100}&runs=${runs.value}`)
  } catch (e) {
    error.value = 'Не вдалося виконати аналіз. Перевірте, чи запущено сервер і чи завантажено дані (python -m app.seed_enterprise).'
  } finally {
    loading.value = false
  }
}
onMounted(load)

const M = METHODS.matrix.color
const C = METHODS.combined.color
const MC = computed(() => data.value?.monte_carlo)
const factorLabel = (k) => (k === 1 ? '0' : `${k > 1 ? '+' : '−'}${Math.round(Math.abs(k - 1) * 100)}%`)

// --- 1. OAT: імовірності кроків атаки ---
const leavesEl = useChart(() => {
  if (!data.value) return {}
  const rows = data.value.oat.leaves
  return {
    toolbox: saveAsImage, tooltip: { trigger: 'axis' }, legend: { top: 0 },
    grid: { left: 48, right: 56, top: 56, bottom: 44 },
    xAxis: { type: 'category', data: rows.map((r) => factorLabel(r.factor)), name: 'Зміна p_i', nameLocation: 'middle', nameGap: 28 },
    yAxis: [{ type: 'value', name: 'Середній бал', min: 0, max: 15, interval: 3 }, { type: 'value', name: 'Змінили рівень', max: 1, axisLabel: { formatter: (v) => `${v * 100}%` }, splitLine: { show: false } }],
    series: [
      { name: 'Поточний ризик', type: 'line', data: rows.map((r) => r.mean_score), itemStyle: { color: C }, symbolSize: 7 },
      { name: 'Залишковий ризик', type: 'line', data: rows.map((r) => r.mean_residual), itemStyle: { color: '#16a34a' }, symbolSize: 7 },
      { name: 'Частка зі зміною рівня', type: 'bar', yAxisIndex: 1, data: rows.map((r) => r.level_changed), itemStyle: { color: C, opacity: 0.25 }, barMaxWidth: 26 },
    ],
  }
}, () => data.value)

// --- 2. OAT: ефективність заходів ---
const effEl = useChart(() => {
  if (!data.value) return {}
  const rows = data.value.oat.effectiveness
  return {
    toolbox: saveAsImage, tooltip: { trigger: 'axis' }, legend: { top: 0, right: 40 },
    grid: { left: 48, right: 56, top: 72, bottom: 44 },
    xAxis: { type: 'category', data: rows.map((r) => factorLabel(r.factor)), name: 'Зміна ε_j', nameLocation: 'middle', nameGap: 28 },
    yAxis: [{ type: 'value', name: 'Залишковий бал', min: 0, max: 8 }, { type: 'value', name: 'Змінили рівень', max: 1, axisLabel: { formatter: (v) => `${v * 100}%` }, splitLine: { show: false } }],
    series: [
      { name: 'Комбінований', type: 'line', data: rows.map((r) => r.mean_residual), itemStyle: { color: C }, symbolSize: 7 },
      { name: 'Матриця', type: 'line', data: rows.map((r) => r.matrix_mean_residual), itemStyle: { color: M }, lineStyle: { type: 'dashed' }, symbolSize: 6 },
      { name: 'Комбінований: зміна рівня', type: 'bar', yAxisIndex: 1, data: rows.map((r) => r.residual_level_changed), itemStyle: { color: C, opacity: 0.25 }, barMaxWidth: 18 },
      { name: 'Матриця: зміна рівня', type: 'bar', yAxisIndex: 1, data: rows.map((r) => r.matrix_residual_level_changed), itemStyle: { color: M, opacity: 0.35 }, barMaxWidth: 18 },
    ],
  }
}, () => data.value)

// --- 3. Монте-Карло: інтервали балів сценаріїв ---
const mcEl = useChart(() => {
  if (!MC.value) return {}
  const rows = [...MC.value.scenarios].sort((a, b) => b.score - a.score)
  return {
    toolbox: saveAsImage,
    tooltip: {
      trigger: 'axis', axisPointer: { type: 'shadow' },
      formatter: (ps) => {
        const r = rows[ps[0].dataIndex]
        return `${r.name}<br/>Бал: ${fmt(r.score)} · 90% інтервал: ${fmt(r.p05)} – ${fmt(r.p95)}<br/>Рівень зберігається: ${pct(r.level_stability)}`
      },
    },
    legend: { top: 0, data: ['90% інтервал', 'Базовий бал'] },
    grid: { left: 48, right: 16, top: 40, bottom: 150 },
    xAxis: { type: 'category', data: rows.map((r) => r.name), axisLabel: { rotate: 60, fontSize: 9, width: 160, overflow: 'truncate' } },
    yAxis: { type: 'value', name: 'Бал ризику', min: 0, max: 25 },
    series: [
      { name: 'base', type: 'bar', stack: 'ci', data: rows.map((r) => r.p05), itemStyle: { color: 'transparent' }, silent: true },
      { name: '90% інтервал', type: 'bar', stack: 'ci', data: rows.map((r) => +(r.p95 - r.p05).toFixed(2)), itemStyle: { color: C, opacity: 0.3 } },
      { name: 'Базовий бал', type: 'scatter', data: rows.map((r) => ({ value: r.score, itemStyle: { color: levelByName(r.level).color, borderColor: '#0f172a' } })), symbolSize: 8 },
    ],
  }
}, () => data.value)

// --- 4. Еластичність залишкового ризику за ефективністю заходів ---
const measuresEl = useChart(() => {
  if (!data.value) return {}
  const ms = [...data.value.elasticity.measures].sort((a, b) => b.elasticity - a.elasticity)
  return {
    toolbox: saveAsImage, tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    grid: { left: 230, right: 32, top: 24, bottom: 44 },
    xAxis: { type: 'value', name: 'Еластичність R′ за ε', nameLocation: 'middle', nameGap: 28 },
    yAxis: { type: 'category', data: ms.map((m) => `${m.name} (${m.scenarios})`), axisLabel: { width: 220, overflow: 'truncate', fontSize: 11 } },
    series: [{ type: 'bar', data: ms.map((m) => m.elasticity), itemStyle: { color: C } }],
  }
}, () => data.value)

const topElastic = computed(() => data.value
  ? [...data.value.elasticity.scenarios].sort((a, b) => b.elasticity_likelihood - a.elasticity_likelihood)
  : [])
</script>

<template>
  <div class="space-y-6">
    <header class="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 class="text-2xl font-semibold text-slate-900">Аналіз чутливості</h1>
        <p class="text-sm text-slate-500">
          Стійкість оцінок комбінованого методу до ймовірностей кроків атаки, ефективності заходів захисту та параметрів нечіткої моделі
        </p>
      </div>
      <div class="flex items-center gap-3 text-sm">
        <label class="text-slate-500">Розкид ±<input v-model.number="spread" type="number" min="5" max="50" step="5" class="mx-1 w-14 rounded-md border border-slate-300 px-2 py-1" />%</label>
        <label class="text-slate-500">Прогонів <input v-model.number="runs" type="number" min="10" max="2000" step="50" class="ml-1 w-20 rounded-md border border-slate-300 px-2 py-1" /></label>
        <button :disabled="loading" class="rounded-lg bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50" @click="load">
          {{ loading ? 'Обчислення…' : 'Перерахувати' }}
        </button>
      </div>
    </header>

    <p v-if="error" class="rounded-lg bg-red-50 px-4 py-3 text-sm text-red-700">{{ error }}</p>

    <template v-if="data && data.scenarios">
      <section class="grid grid-cols-2 gap-4 xl:grid-cols-6">
        <div v-for="[label, value, hint] in [
          ['Сценаріїв', data.scenarios, `${MC.runs} прогонів, ±${Math.round(MC.spread * 100)}%`],
          ['Рівень зберігається', pct(MC.summary.mean_level_stability), `стійких (≥ 90%): ${MC.summary.stable_scenarios}`],
          ['Залишковий рівень', pct(MC.summary.mean_residual_level_stability), `стійких: ${MC.summary.stable_residual_scenarios}`],
          ['Спірмен ρ з базовим', fmt(MC.summary.spearman_mean, 3), `мінімум ${fmt(MC.summary.spearman_min, 3)}`],
          [`Перетин топ-${MC.top_n}`, pct(MC.summary.top_overlap_mean), 'у середньому'],
          ['Відн. ширина інтервалу', pct(MC.summary.mean_rel_interval), '(p95 − p5) / бал'],
        ]" :key="label" class="rounded-xl bg-white p-4 shadow-sm ring-1 ring-slate-200">
          <p class="text-xs text-slate-500">{{ label }}</p>
          <p class="mt-1 text-lg font-semibold">{{ value }}</p>
          <p class="text-xs text-slate-400">{{ hint }}</p>
        </div>
      </section>

      <section class="grid gap-6 xl:grid-cols-2">
        <Panel title="Чутливість до ймовірностей кроків атаки" subtitle="Усі p_i помножено на спільний коефіцієнт; решта даних незмінна">
          <div ref="leavesEl" class="h-80 w-full"></div>
        </Panel>
        <Panel title="Чутливість до ефективності заходів захисту" subtitle="Усі ε_j помножено на спільний коефіцієнт (обмеження до 1)">
          <div ref="effEl" class="h-80 w-full"></div>
        </Panel>
      </section>

      <Panel title="Невизначеність оцінок (Монте-Карло)" subtitle="Одночасне випадкове збурення всіх p_i та ε_j; смуга — 90% інтервал балу, точка — базова оцінка">
        <div ref="mcEl" class="h-[460px] w-full"></div>
      </Panel>

      <section class="grid gap-6 xl:grid-cols-2">
        <Panel title="Еластичність ризику за ймовірністю" :subtitle="`Відносна зміна балу на відносну зміну входу, ±${Math.round(data.elasticity.delta * 100)}%`">
          <div class="max-h-[520px] overflow-y-auto">
            <table class="w-full text-left text-xs">
              <thead class="sticky top-0 border-b border-slate-200 bg-white uppercase text-slate-500">
                <tr><th class="py-2 pr-2">Сценарій</th><th class="px-2 text-center">L</th><th class="px-2 text-center">Бал</th><th class="px-2">Рівень</th><th class="px-2 text-center">e(L)</th><th class="px-2">Найвпливовіший крок</th><th class="px-2 text-center">e(p)</th></tr>
              </thead>
              <tbody>
                <tr v-for="r in topElastic" :key="r.id" class="border-b border-slate-100">
                  <td class="py-1.5 pr-2">{{ r.name }}</td>
                  <td class="px-2 text-center">{{ fmt(r.likelihood, 3) }}</td>
                  <td class="px-2 text-center font-semibold">{{ fmt(r.score) }}</td>
                  <td class="px-2"><LevelBadge :level="r.level" /></td>
                  <td class="px-2 text-center font-semibold">{{ fmt(r.elasticity_likelihood, 3) }}</td>
                  <td class="px-2 text-slate-600">{{ r.top_leaf }}</td>
                  <td class="px-2 text-center">{{ fmt(r.top_leaf_elasticity, 3) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Чутливість залишкового ризику до ефективності заходів" subtitle="Еластичність суми R′ сценаріїв заходу за його ε; у дужках — кількість сценаріїв">
          <div ref="measuresEl" class="h-[520px] w-full"></div>
        </Panel>
      </section>

      <Panel title="Варіанти нечіткої моделі" subtitle="Як вибір функцій належності та операцій висновку впливає на оцінки (порівняння з базовим варіантом)">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="border-b border-slate-200 uppercase text-slate-500">
              <tr>
                <th class="py-2 pr-2">Варіант</th><th class="px-2 text-center">Середній бал</th><th class="px-2 text-center">|Δ| сер. / макс.</th>
                <th class="px-2 text-center">Збіг рівнів</th><th class="px-2 text-center">Спірмен</th><th class="px-2 text-center">Різних балів</th>
                <th class="px-2 text-center">Ентропія</th><th class="px-2 text-center">Зниження заходами</th><th class="px-2 text-center">Заходів без ефекту</th>
                <th class="px-2 text-center">Вузли NIST</th><th class="px-2 text-center">Порушень монотонності</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="v in data.variants" :key="v.key" class="border-b border-slate-100" :class="v.key === 'base' ? 'bg-blue-50/50 font-medium' : ''">
                <td class="py-1.5 pr-2">{{ v.title }}</td>
                <td class="px-2 text-center">{{ fmt(v.mean_score) }}</td>
                <td class="px-2 text-center">{{ fmt(v.mean_abs_diff) }} / {{ fmt(v.max_abs_diff) }}</td>
                <td class="px-2 text-center">{{ pct(v.level_agreement) }}</td>
                <td class="px-2 text-center">{{ fmt(v.spearman, 3) }}</td>
                <td class="px-2 text-center">{{ v.distinct_scores }}</td>
                <td class="px-2 text-center">{{ fmt(v.entropy, 3) }}</td>
                <td class="px-2 text-center">{{ pct(v.mean_reduction) }}</td>
                <td class="px-2 text-center">{{ v.measures_without_effect }}</td>
                <td class="px-2 text-center">{{ v.nodes_exact ? 'так' : 'ні' }}</td>
                <td class="px-2 text-center">{{ v.violations }}{{ v.max_drop ? ` (до ${fmt(v.max_drop)})` : '' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="mt-2 text-xs text-slate-400">
          «Вузли NIST» — чи відтворює варіант рівні матриці NIST SP 800-30 у представницьких точках; монотонність перевіряється на сітці 81 × 33 значень входів.
        </p>
      </Panel>
    </template>
  </div>
</template>
