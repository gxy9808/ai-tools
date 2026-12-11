import argparse
import json
import csv
import os

try:
    import yaml
except ImportError:
    yaml = None


def load_sampling_params(base_dir):
    """从 configs/task_config.yaml 中提取采样参数：温度、top_k、top_p。"""
    cfg_path = os.path.join(base_dir, "configs", "task_config.yaml")
    if yaml is None or not os.path.exists(cfg_path):
        return "N/A"

    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}

    gen_cfg = cfg.get("generation_config") or {}
    keys = ("temperature", "top_k", "top_p")
    parts = [f"{k}={gen_cfg[k]}" for k in keys if k in gen_cfg]
    return " | ".join(parts) if parts else "N/A"


def main():
    parser = argparse.ArgumentParser(
        description="统计评测预测结果的 logprob 与 acc，输出整体汇总 CSV（支持任意推理平台，如 NPU/GPU）")
    parser.add_argument("--base_dir", required=True,
                        help="评测结果根目录，例如 D:/project/code/m3-a5/npu/20260819_220800")
    parser.add_argument("--dataset", required=True,
                        help="数据集名（predict/review 同名），例如 aime25_default / "
                             "gpqa_diamond_default / gsm8k_main")
    parser.add_argument("--model", default="minimax",
                        help="predictions/reviews 下的模型目录名，默认 minimax")
    parser.add_argument("--group-size", type=int, default=4,
                        help="每组包含的唯一 index 数量（多选题按组统计），默认 4")
    parser.add_argument("--csv", default=None,
                        help="输出 CSV 文件名（绝对路径），默认 <base_dir>/<dataset 前缀>_logprobs.csv")
    args = parser.parse_args()

    GROUP_SIZE = args.group_size
    predict_file = os.path.join(args.base_dir, "predictions", args.model, args.dataset + ".jsonl")
    review_file = os.path.join(args.base_dir, "reviews", args.model, args.dataset + ".jsonl")

    prefix = args.dataset.replace("_default", "").replace("_main", "")
    csv_path = args.csv or os.path.join(args.base_dir, f"{prefix}_logprobs.csv")

    for f in (predict_file, review_file):
        if not os.path.exists(f):
            raise FileNotFoundError(f"文件不存在: {f}")

    summary_rows = []
    total = 0

    # 加载 reviews 文件中的 acc 得分
    acc_map = {}
    with open(review_file, "r", encoding="utf-8") as f:
        for line in f:
            data = json.loads(line)
            idx = data["index"]
            acc = data["sample_score"]["score"]["value"]["acc"]
            acc_map[idx] = acc

    # 逐题统计：输出 token 长度、logp 平均值、得分
    with open(predict_file, "r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            data = json.loads(line)
            idx = data.get("index", i)

            logprobs_per_question = []
            choices = data["model_output"]["choices"]
            for ch in choices:
                lp_content = ch.get("logprobs", {}).get("content", [])
                for item in lp_content:
                    lp_val = item.get("logprob")
                    if lp_val is not None:
                        logprobs_per_question.append(lp_val)

            summary_rows.append({
                "index": idx,
                "output_tokens": len(logprobs_per_question),
                "logprob_mean": (sum(logprobs_per_question) / len(logprobs_per_question)
                                 if logprobs_per_question else None),
                "acc": acc_map.get(idx),
            })
            total += 1

            if logprobs_per_question:
                mean_lp = sum(logprobs_per_question) / len(logprobs_per_question)
                print(f"index={idx:3d}  output_tokens={len(logprobs_per_question):>6}  "
                      f"logprob_mean={mean_lp:.6f}")
            else:
                print(f"index={idx:3d}  output_tokens=0  logprob_mean=N/A")

    # 按 index 升序，并划分每组包含的唯一 index
    summary_rows.sort(key=lambda r: r["index"])
    unique_indices = sorted(set(r["index"] for r in summary_rows))
    group_of_idx = {}
    for gid, start in enumerate(range(0, len(unique_indices), GROUP_SIZE)):
        for idx in unique_indices[start:start + GROUP_SIZE]:
            group_of_idx[idx] = gid

    # 先计算每组统计
    group_stats = {}
    for gid in set(group_of_idx.values()):
        rows_in_group = [r for r in summary_rows if group_of_idx[r["index"]] == gid]
        accs = [r["acc"] for r in rows_in_group if r["acc"] is not None]
        tokens = [r["output_tokens"] for r in rows_in_group]
        means = [r["logprob_mean"] for r in rows_in_group if r["logprob_mean"] is not None]
        group_stats[gid] = {
            "acc": sum(accs) / len(accs) if accs else None,
            "tokens_mean": sum(tokens) / len(tokens),
            "logprob_mean": sum(means) / len(means) if means else None,
        }

    # 写整体汇总 CSV
    with open(csv_path, "w", encoding="utf-8", newline="") as csvf:
        writer = csv.writer(csvf)
        writer.writerow(["question_group", "index", "output_tokens", "logprob_mean", "acc",
                         "group_output_tokens_mean", "group_logprob_mean", "group_acc"])

        for r in summary_rows:
            mean_str = f"{r['logprob_mean']:.6f}" if r['logprob_mean'] is not None else "N/A"
            acc_str = int(r["acc"]) if r["acc"] is not None else "N/A"
            gid = group_of_idx[r["index"]]
            gs = group_stats[gid]
            group_tokens_str = f"{gs['tokens_mean']:.1f}"
            group_lp_str = f"{gs['logprob_mean']:.6f}" if gs['logprob_mean'] is not None else "N/A"
            group_acc_str = f"{gs['acc']:.3f}" if gs['acc'] is not None else "N/A"
            writer.writerow([gid, r["index"], r["output_tokens"], mean_str, acc_str,
                             group_tokens_str, group_lp_str, group_acc_str])

        # 在 CSV 末尾追加总分
        acc_count = sum(1 for r in summary_rows if r["acc"] is not None and r["acc"] == 1)
        acc_score = acc_count / total * 100
        writer.writerow([])
        writer.writerow([f"Acc score: {acc_count}/{total} = {acc_score:.2f}%"])

        # 末尾追加：数据集名称、结果、采样参数配置
        writer.writerow([])
        writer.writerow(["dataset", args.dataset])
        writer.writerow(["result", f"Acc score: {acc_count}/{total} = {acc_score:.2f}%"])
        writer.writerow(["sampling_params", load_sampling_params(args.base_dir)])

    # 终端输出
    output_tokens_list = [r["output_tokens"] for r in summary_rows]
    valid_means = [r["logprob_mean"] for r in summary_rows if r["logprob_mean"] is not None]

    print("\n" + "=" * 70)
    print(f"Total questions: {total}  (GROUP_SIZE={GROUP_SIZE} distinct indices per group)")
    print(f"Acc score: {acc_count}/{total} = {acc_score:.2f}%")
    print(f"Output tokens: min={min(output_tokens_list)}, "
          f"max={max(output_tokens_list)}, "
          f"mean={sum(output_tokens_list) / len(output_tokens_list):.2f}")
    print(f"Logprob mean per question: "
          f"min={min(valid_means):.6f}, max={max(valid_means):.6f}, "
          f"avg_of_means={sum(valid_means) / len(valid_means):.6f}")
    print(f"\n已保存到: {csv_path}")


if __name__ == "__main__":
    main()
