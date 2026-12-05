import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { CheckCircle2, RotateCcw, Save, SlidersHorizontal } from "lucide-react";
import { AnimatedSelect } from "@/components/ui/AnimatedSelect";
import { IconSpinnerSwap, PanelSpinner } from "@/components/ui/Spinner";
import { useConfig, useUpdateConfig } from "@/hooks/useIncidents";
import {
  BANNER_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
  triggerRipple,
} from "@/lib/motion";
import { cn } from "@/lib/utils";
import type { AIProvider, RBAWeights } from "@/types/incident";

interface SettingsViewProps {
  onNotify: (title: string, message: string) => void;
}

const DEFAULT_WEIGHTS: RBAWeights = {
  w_level: 1.5,
  w_count: 3.0,
  w_variety: 2.5,
  w_tactic: 5.0,
};

const DEFAULT_MODELS: Record<AIProvider, string> = {
  mock: "deterministic-mock-v1",
  openai: "gpt-4o-mini",
  gemini: "gemini-2.0-flash",
  ollama: "llama3.1",
};

const PROVIDER_OPTIONS = [
  { value: "mock", label: "Mock (Deterministic Offline)" },
  { value: "openai", label: "OpenAI" },
  { value: "gemini", label: "Google Gemini" },
  { value: "ollama", label: "Ollama (Local)" },
];

/**
 * Runtime SOC operational parameters view (UR-4): correlation window, RBA weights, and LLM settings.
 */
export function SettingsView({ onNotify }: SettingsViewProps) {
  const { data: config, isLoading } = useConfig();
  const updateConfig = useUpdateConfig();

  const [windowMinutes, setWindowMinutes] = useState<number>(10);
  const [pivotDstIp, setPivotDstIp] = useState<boolean>(false);
  const [weights, setWeights] = useState<RBAWeights>(DEFAULT_WEIGHTS);
  const [provider, setProvider] = useState<AIProvider>("mock");
  const [model, setModel] = useState<string>(DEFAULT_MODELS.mock);
  const [apiKey, setApiKey] = useState<string>("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [activeAction, setActiveAction] = useState<"save" | "reset" | null>(
    null
  );

  useEffect(() => {
    if (!config) return;
    setWindowMinutes(config.window_minutes);
    setPivotDstIp(config.pivot_dst_ip);
    setWeights(config.rba_weights);
    setProvider(config.llm_provider);
    setModel(config.llm_model);
    setApiKey("");
    setValidationError(null);
  }, [config]);

  if (isLoading || !config) {
    return (
      <div className="glass-panel rounded-xl">
        <PanelSpinner
          className="min-h-[420px]"
          label="Loading runtime configuration"
        />
      </div>
    );
  }

  const dirty =
    windowMinutes !== config.window_minutes ||
    pivotDstIp !== config.pivot_dst_ip ||
    weights.w_level !== config.rba_weights.w_level ||
    weights.w_count !== config.rba_weights.w_count ||
    weights.w_variety !== config.rba_weights.w_variety ||
    weights.w_tactic !== config.rba_weights.w_tactic ||
    provider !== config.llm_provider ||
    model.trim() !== config.llm_model ||
    apiKey.trim().length > 0;

  const validate = (): string | null => {
    if (
      !Number.isFinite(windowMinutes) ||
      windowMinutes < 5 ||
      windowMinutes > 30
    ) {
      return "Sliding window duration must be between 5 and 30 minutes.";
    }
    const weightEntries: Array<[string, number]> = [
      ["w_level", weights.w_level],
      ["w_count", weights.w_count],
      ["w_variety", weights.w_variety],
      ["w_tactic", weights.w_tactic],
    ];
    for (const [name, val] of weightEntries) {
      if (!Number.isFinite(val) || val < 0 || val > 20) {
        return `Weight '${name}' must be between 0 and 20.`;
      }
    }
    if (!model.trim()) {
      return "LLM model identifier cannot be empty.";
    }
    return null;
  };

  const handleProviderChange = (nextVal: string) => {
    const nextProv = nextVal as AIProvider;
    const isUsingDefaultModel = Object.values(DEFAULT_MODELS).includes(
      model.trim()
    );
    setProvider(nextProv);
    if (isUsingDefaultModel || !model.trim()) {
      setModel(DEFAULT_MODELS[nextProv]);
    }
  };

  const handleSave = async (event: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(event);
    const err = validate();
    if (err) {
      setValidationError(err);
      return;
    }
    setValidationError(null);
    setActiveAction("save");
    try {
      await updateConfig.mutateAsync({
        window_minutes: Math.round(windowMinutes),
        pivot_dst_ip: pivotDstIp,
        rba_weights: weights,
        llm_provider: provider,
        llm_model: model.trim(),
        ...(apiKey.trim() ? { llm_api_key: apiKey.trim() } : {}),
      });
      setApiKey("");
      onNotify(
        "Configuration applied",
        "Correlation window, RBA weights, and AI settings updated."
      );
    } catch (errObj) {
      setValidationError(
        errObj instanceof Error ? errObj.message : "Failed to save settings."
      );
    } finally {
      setActiveAction(null);
    }
  };

  const handleReset = async (event: React.MouseEvent<HTMLButtonElement>) => {
    triggerRipple(event);
    setValidationError(null);
    setActiveAction("reset");
    try {
      await updateConfig.mutateAsync({
        window_minutes: 10,
        rba_weights: DEFAULT_WEIGHTS,
        pivot_dst_ip: false,
        llm_provider: "mock",
        llm_model: DEFAULT_MODELS.mock,
      });
      setApiKey("");
      onNotify(
        "Configuration applied",
        "Restored default correlation window, RBA weights, and Mock engine."
      );
    } catch (errObj) {
      setValidationError(
        errObj instanceof Error ? errObj.message : "Failed to reset defaults."
      );
    } finally {
      setActiveAction(null);
    }
  };

  return (
    <div className="space-y-6 pb-20">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">
            Operational Settings
          </h1>
          <SlidersHorizontal
            className="h-5 w-5 text-orange-400"
            aria-hidden="true"
          />
        </div>
        <span className="text-xs font-medium text-zinc-400">
          Updates recalculate live incident queue RBA scores immediately
        </span>
      </div>

      <AnimatePresence>
        {validationError && (
          <motion.div
            key="settings-error"
            role="alert"
            variants={BANNER_VARIANTS}
            initial="initial"
            animate="animate"
            exit="exit"
            className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300"
          >
            {validationError}
          </motion.div>
        )}
      </AnimatePresence>

      <motion.div
        variants={STAGGER_CONTAINER(0.05)}
        initial="initial"
        animate="animate"
        className="grid grid-cols-1 gap-6 lg:grid-cols-12"
      >
        {/* Correlation Panel */}
        <motion.section
          variants={STAGGER_ITEM}
          className="glass-panel space-y-4 rounded-xl p-6 lg:col-span-6"
        >
          <div>
            <h2 className="text-base font-medium text-zinc-100">
              Correlation Window
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              Sliding temporal window (delta-t) used when clustering alerts by
              entity pivot.
            </p>
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <label
                htmlFor="settings-window-number"
                className="text-xs font-medium text-zinc-300"
              >
                Window duration (minutes, 5 to 30)
              </label>
              <input
                id="settings-window-number"
                type="number"
                min={5}
                max={30}
                step={1}
                value={windowMinutes}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setWindowMinutes(Number.isNaN(val) ? 5 : val);
                }}
                className="h-9 w-24 rounded-md border border-zinc-700 bg-zinc-950 px-3 text-right font-mono text-sm text-zinc-100 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
              />
            </div>

            <input
              aria-label="Correlation window duration slider"
              type="range"
              min={5}
              max={30}
              step={1}
              value={Math.min(30, Math.max(5, windowMinutes || 10))}
              onChange={(e) => setWindowMinutes(Number(e.target.value))}
              className="w-full cursor-pointer accent-orange-500"
            />
            <div className="flex justify-between font-mono text-[11px] text-zinc-400">
              <span>5m</span>
              <span>10m (default)</span>
              <span>15m</span>
              <span>30m</span>
            </div>
          </div>

          <div className="border-t border-zinc-800/80 pt-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <label
                  htmlFor="settings-pivot-dst-ip"
                  className="text-xs font-medium text-zinc-200"
                >
                  Destination IP pivoting (dst_ip)
                </label>
                <p className="mt-1 text-[11px] leading-relaxed text-zinc-400">
                  Off by default so unrelated scanners hitting a shared host IP stay separate.
                  Enable for multi-source DDoS or fan-in campaign correlation on future ingests.
                </p>
              </div>
              <button
                id="settings-pivot-dst-ip"
                type="button"
                role="switch"
                aria-checked={pivotDstIp}
                aria-label="Toggle destination IP pivoting"
                onClick={() => setPivotDstIp((prev) => !prev)}
                className={cn(
                  "relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-200 ease-out focus:outline-none focus:ring-2 focus:ring-orange-500/40 active:scale-[0.96]",
                  pivotDstIp
                    ? "border-orange-500/60 bg-orange-500/80"
                    : "border-zinc-700 bg-zinc-900"
                )}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    "pointer-events-none inline-block h-4 w-4 rounded-full bg-zinc-100 shadow transition-transform duration-200 ease-out",
                    pivotDstIp ? "translate-x-5" : "translate-x-1"
                  )}
                />
              </button>
            </div>
          </div>
        </motion.section>

        {/* LLM Provider Panel */}
        <motion.section
          variants={STAGGER_ITEM}
          className="glass-panel space-y-4 rounded-xl p-6 lg:col-span-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-medium text-zinc-100">
                LLM Provider &amp; Credentials
              </h2>
              <p className="mt-1 text-xs text-zinc-400">
                Select inference engine and configure runtime credentials.
              </p>
            </div>
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium",
                config.api_key_configured
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-300"
              )}
            >
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              {config.api_key_configured ? "Configured" : "Key Missing"}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="settings-provider-select"
                className="block text-xs font-medium text-zinc-300"
              >
                Provider
              </label>
              <AnimatedSelect
                id="settings-provider-select"
                ariaLabel="LLM Provider"
                value={provider}
                options={PROVIDER_OPTIONS}
                onChange={handleProviderChange}
                menuMinWidth={210}
                triggerClassName="h-9 w-full justify-between border-zinc-700 bg-zinc-950 text-xs text-zinc-100"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="settings-model-input"
                className="block text-xs font-medium text-zinc-300"
              >
                Model identifier
              </label>
              <input
                id="settings-model-input"
                type="text"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                spellCheck={false}
                className="h-9 w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="settings-apikey-input"
              className="block text-xs font-medium text-zinc-300"
            >
              API Key (write-only)
            </label>
            <input
              id="settings-apikey-input"
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={
                config.api_key_configured
                  ? "Leave blank to keep existing credential"
                  : "Enter provider API key"
              }
              autoComplete="new-password"
              className="h-9 w-full rounded-md border border-zinc-700 bg-zinc-950 px-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
            />
            <p className="text-[11px] text-zinc-400">
              Stored in backend memory only; never returned by the API.
            </p>
          </div>
        </motion.section>

        {/* RBA Weights Panel */}
        <motion.section
          variants={STAGGER_ITEM}
          className="glass-panel space-y-4 rounded-xl p-6 lg:col-span-12"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h2 className="text-base font-medium text-zinc-100">
                RBA Risk Scoring Weights
              </h2>
              <p className="mt-1 text-xs text-zinc-400">
                Tune continuous cluster ranking coefficients (0 to 20). Saving
                recomputes active incident scores in place.
              </p>
            </div>
            <div className="rounded-lg border border-orange-500/25 bg-orange-500/10 px-3 py-1.5 font-mono text-xs text-orange-200">
              Risk = {weights.w_level.toFixed(1)}·MaxLevel +{" "}
              {weights.w_count.toFixed(1)}·ln(1+N) +{" "}
              {weights.w_variety.toFixed(1)}·Variety +{" "}
              {weights.w_tactic.toFixed(1)}·Tactic
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {(
              [
                {
                  key: "w_level",
                  label: "Max Level Weight (w_level)",
                  desc: "Multiplies cluster max Wazuh rule level",
                },
                {
                  key: "w_count",
                  label: "Accumulation Weight (w_count)",
                  desc: "Multiplies ln(1 + alert count)",
                },
                {
                  key: "w_variety",
                  label: "Rule Variety Weight (w_variety)",
                  desc: "Multiplies distinct rule ID count",
                },
                {
                  key: "w_tactic",
                  label: "High-Impact Tactic Boost (w_tactic)",
                  desc: "Added for Execution, Credential Access, or PrivEsc",
                },
              ] as Array<{
                key: keyof RBAWeights;
                label: string;
                desc: string;
              }>
            ).map((field) => (
              <div
                key={field.key}
                className="space-y-1.5 rounded-lg border border-zinc-800/70 bg-zinc-950/60 p-3.5"
              >
                <label
                  htmlFor={`weight-${field.key}`}
                  className="block text-xs font-medium text-zinc-200"
                >
                  {field.label}
                </label>
                <input
                  id={`weight-${field.key}`}
                  type="number"
                  min={0}
                  max={20}
                  step={0.5}
                  value={weights[field.key]}
                  onChange={(e) => {
                    const num = Number(e.target.value);
                    setWeights((prev) => ({
                      ...prev,
                      [field.key]: Number.isNaN(num) ? 0 : num,
                    }));
                  }}
                  className="h-9 w-full rounded-md border border-zinc-700 bg-zinc-900 px-3 font-mono text-sm text-zinc-100 focus:border-orange-500/60 focus:outline-none focus:ring-1 focus:ring-orange-500/40"
                />
                <p className="text-[11px] leading-snug text-zinc-400">
                  {field.desc}
                </p>
              </div>
            ))}
          </div>
        </motion.section>
      </motion.div>

      {/* Footer Actions */}
      <div className="flex flex-wrap items-center justify-start gap-3 border-t border-zinc-800/60 pt-4">
        <button
          type="button"
          onClick={(e) => void handleReset(e)}
          disabled={updateConfig.isPending}
          aria-busy={activeAction === "reset" ? "true" : undefined}
          className="press-physics inline-flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md border border-zinc-700 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <IconSpinnerSwap
            loading={activeAction === "reset"}
            spinnerClassName="text-orange-400"
            icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
          />
          <span>Reset to defaults</span>
        </button>

        <button
          type="button"
          onClick={(e) => void handleSave(e)}
          disabled={updateConfig.isPending || !dirty}
          aria-busy={activeAction === "save" ? "true" : undefined}
          className="press-physics inline-flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md border border-orange-400/20 bg-gradient-to-b from-orange-500 to-orange-600 px-4 py-2 text-xs font-medium text-white shadow-lg shadow-orange-900/20 hover:from-orange-400 hover:to-orange-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <IconSpinnerSwap
            loading={activeAction === "save"}
            spinnerClassName="text-white"
            icon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
          />
          <span>
            {activeAction === "save" ? "Saving..." : "Save changes"}
          </span>
        </button>
      </div>
    </div>
  );
}
