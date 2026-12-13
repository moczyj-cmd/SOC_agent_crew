# Local LLM Provenance & License Manifest

All models listed below are executed locally via Ollama on air-gapped / telemetry-disabled infrastructure (`soc_agent_crew`) for defensive cybersecurity research, log triage, and educational study. None of the weights are redistributed with this repository.

## Active & Archived Model Inventory

| Ollama Tag | Pipeline Role | Upstream Developer | Base Architecture / Lineage | License | Verbatim License File | Source URL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `gemma4:26b` | Tier 2 Manager & Interactive Study | Google DeepMind (USA) | Gemma 4 26B-A4B MoE (U.S. Origin) | Apache License 2.0 | `MODEL_LICENSES/Apache-2.0.txt` | https://huggingface.co/google/gemma-4-26B-A4B-it |
| `granite4.2:8b` | Tier 1 Grunt (Structured Extraction) | IBM Research (USA) | Granite 4.2 8B Dense (U.S. Origin) | Apache License 2.0 | `MODEL_LICENSES/Apache-2.0.txt` | https://huggingface.co/ibm-granite/granite-4.2-8b |
| `nemotron-3.5-bolt:e4b` | Tier 1 Grunt (Legacy / Fast Baseline) | NVIDIA Corporation (USA) | Post-trained on Google Gemma 4 E4B (U.S. Origin) | OpenMDW License Agreement v1.1 | `MODEL_LICENSES/OpenMDW-1.1.txt` | https://huggingface.co/nvidia/NVIDIA-Nemotron-3.5-Bolt-E4B-BF16 |
| `hermes3:8b` | Tier 2 Manager (Legacy Baseline) | Nous Research (USA) | Post-trained on Meta Llama 3 8B (U.S. Origin) | Llama 3 Community License | `MODEL_LICENSES/Llama-3-Community-License.txt` | https://huggingface.co/NousResearch/Hermes-3-Llama-3.1-8B |

## Local Verification Log

To verify local image digests and quantization tags against Ollama's local registry:

```bash
ollama list
ollama show gemma4:26b --modelfile
ollama show granite4.2:8b --modelfile
