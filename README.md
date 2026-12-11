# ai-tools

AI 相关实用脚本与工具集 / Collection of AI-related utility scripts and tools.

## Scripts

### stats_logprobs

Statistics tool for LLM benchmark evaluation results (platform-agnostic, works with
NPU / GPU / any inference backend).
Parses prediction/review JSONL outputs and generates a summary CSV containing
per-question output token length, mean logprob, accuracy, and group-level statistics.
Dataset name, result, and sampling parameters (temperature / top_k / top_p) are
appended at the end of the CSV.

```bash
python scripts/stats_logprobs.py --base_dir <benchmark_output_dir> --dataset <dataset_name>
```

Example:

```bash
python scripts/stats_logprobs.py \
  --base_dir D:/project/code/m3-a5/npu/20260826_154706 \
  --dataset aime25_default
```

#### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--base_dir` | Benchmark output root directory (required) | - |
| `--dataset` | Dataset name used for both predict/review files (required) | - |
| `--model` | Model directory under predictions/reviews | `minimax` |
| `--group-size` | Number of unique indices per question group | `4` |
| `--csv` | Output CSV file path (absolute) | `<base_dir>/<dataset_prefix>_logprobs.csv` |

#### CSV Columns

`question_group, index, output_tokens, logprob_mean, acc, group_output_tokens_mean, group_logprob_mean, group_acc`

Followed by footer rows: `dataset`, `result` (Acc score), and `sampling_params`.
