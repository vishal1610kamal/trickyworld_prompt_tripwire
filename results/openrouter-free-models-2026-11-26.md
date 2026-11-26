# OpenRouter's free models and what happens to their prompts (26 November 2026)

Every model on OpenRouter with a `:free` ID on 2026-11-26 (21 models, one endpoint each). For each endpoint, OpenRouter
keeps a data policy record (`training`, `retainsPrompts`, retention days, terms of service) that its model pages are
built from; OpenRouter's docs call this "our best knowledge", not a definitive source of a provider's policy. ZDR
status is from `https://openrouter.ai/api/v1/endpoints/zdr` the same day.

Of the 11 free models that answer in text, 11 keep prompts, 6 may train on them, and 0 are on the ZDR list.
Across all 21: 19 keep prompts, 11 may train on them, 2 are on the ZDR list.

| Model | Output | May train on prompts | Keeps prompts | Days kept (if stated) | On ZDR list | Terms |
|---|---|---|---|---|---|---|
| `baidu/ernie-5.5-flash-preview:free` | text | no | yes |  | no | [link](https://intl.cloud.baidu.com/en/doc/Agreements/s/bmesahnjh-intl-en) |
| `fish-audio/s2.1-pro-free:free` | speech | no | yes |  | no | [link](https://fish.audio/terms) |
| `google/gemma-4-26b-a4b-it:free` | text | no | yes | 55 | no | [link](https://cloud.google.com/terms/) |
| `google/gemma-4-31b-it:free` | text | no | yes | 55 | no | [link](https://cloud.google.com/terms/) |
| `heygen/heygen-voice-1-turbo:free` | speech | no | yes |  | no | [link](https://www.heygen.com/terms) |
| `inclusionai/ling-3.2-flash:free` | text | no | yes |  | no | [link](https://maas-global.oss-ap-southeast-1.aliyuncs.com/Terms%20of%20Service.pdf) |
| `liquid/lfm-3-1.7b:free` | text | yes | yes |  | no | [link](https://www.liquid.ai/terms-conditions) |
| `nvidia/nemotron-3-embed-1b:free` | embeddings | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free` | text | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3-ultra-550b-a55b:free` | text | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3.5-embed-1b:free` | embeddings | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3.5-embed-8b:free` | embeddings | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3.5-lightning:free` | text | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3.5-rerank-8b:free` | rerank | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `nvidia/nemotron-3.5-super-vl:free` | text | yes | yes |  | no | [link](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf) |
| `particle-ai/particle-1:free` | text | yes | yes |  | no | [link](https://particle.ai/terms/) |
| `perplexity/pplx-decider-flash-v1.3:free` | decisions | no | no |  | yes | [link](https://www.perplexity.ai/hub/legal/perplexity-api-terms-of-service) |
| `perplexity/pplx-decider-v1.3:free` | decisions | no | no |  | yes | [link](https://www.perplexity.ai/hub/legal/perplexity-api-terms-of-service) |
| `recraft/recraft-v4.1-flash-v2:free` | image | yes | yes |  | no | [link](https://www.recraft.ai/legal/developer-terms) |
| `recursive/flint-v1.0:free` | text | no | yes |  | no | [link](https://recursive.com/legal/terms-of-use) |
| `respan/span-01-lite:free` | decisions | no | yes |  | no | [link](https://respan.ai/legal/terms-of-use) |
