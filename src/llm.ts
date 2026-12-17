import { anthropic } from '@ai-sdk/anthropic';
import { deepseek } from '@ai-sdk/deepseek';
import { openai } from '@ai-sdk/openai';
import { createOpenAICompatible } from '@ai-sdk/openai-compatible';
import { defaultSettingsMiddleware, wrapLanguageModel, type LanguageModel } from 'ai';

/** Picks the chat model from LLM_PROVIDER / LLM_MODEL. DeepSeek is the default. */
export function getModel(): { model: LanguageModel; label: string } {
  const provider = process.env.LLM_PROVIDER ?? 'deepseek';
  const id = process.env.LLM_MODEL || (provider === 'deepseek' ? 'deepseek-flash' : undefined);
  if (!id) throw new Error(`LLM_MODEL is required when LLM_PROVIDER=${provider}`);
  const label = `${provider}/${id}`;
  switch (provider) {
    case 'deepseek': {
      // DeepSeek V4 thinks by default; LLM_THINKING=off turns it off (cheaper, and an interesting ablation).
      if (process.env.LLM_THINKING !== 'off') return { model: deepseek(id), label };
      const settings = { providerOptions: { deepseek: { thinking: { type: 'disabled' } } } };
      return { model: wrapLanguageModel({ model: deepseek(id), middleware: defaultSettingsMiddleware({ settings }) }), label: `${label} (thinking off)` };
    }
    case 'openai':
      return { model: openai(id), label };
    case 'anthropic':
      return { model: anthropic(id), label };
    case 'ollama': {
      const baseURL = process.env.OLLAMA_BASE_URL ?? 'http://localhost:11434/v1';
      return { model: createOpenAICompatible({ name: 'ollama', baseURL })(id), label };
    }
    default:
      throw new Error(`Unknown LLM_PROVIDER: ${provider}`);
  }
}
