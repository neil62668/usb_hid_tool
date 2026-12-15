import argparse
import json
import re
from pathlib import Path


def parse_cmd_txt(txt_path: Path) -> tuple[list[dict[str, str]], list[str]]:
    """解析 [CommandName],[Command] 格式的純文字命令檔"""
    commands: list[dict[str, str]] = []
    errors: list[str] = []

    with txt_path.open("r", encoding="utf-8") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue

            if not (line.startswith("[") and line.endswith("]")):
                errors.append(f"第 {line_num} 行: 必須以 '[' 開頭並以 ']' 結尾 -> {line}")
                continue

            parts = line[1:-1].split("],[")
            if len(parts) != 2:
                errors.append(f"第 {line_num} 行: 必須僅包含一組 '],[' 分隔符 -> {line}")
                continue

            cmd_name = parts[0].strip()
            cmd_hex_raw = parts[1].strip()

            if not cmd_name:
                errors.append(f"第 {line_num} 行: command_name 不可為空白")
                continue

            if not cmd_hex_raw or not re.fullmatch(r"[0-9A-Fa-f\s]+", cmd_hex_raw):
                errors.append(f"第 {line_num} 行: command_hex 包含非法字元 -> {cmd_hex_raw}")
                continue

            clean_hex = "".join(cmd_hex_raw.split()).upper()
            if len(clean_hex) % 2 != 0:
                errors.append(f"第 {line_num} 行: HEX 字元數必須為偶數 -> {cmd_hex_raw}")
                continue

            formatted_hex = " ".join(clean_hex[i : i + 2] for i in range(0, len(clean_hex), 2))
            commands.append(
                {
                    "command_name": cmd_name,
                    "command_hex": formatted_hex,
                }
            )

    return commands, errors


def convert_to_grouped_json(
    txt_path: str | Path,
    json_path: str | Path = "cmd_list.json",
) -> None:
    src_file = Path(txt_path)
    dst_file = Path(json_path)

    if not src_file.exists():
        print(f"找不到來源檔案: {src_file}")
        return

    while True:
        command_type = input("請輸入 command_type 名稱（例如 command_type_01）: ").strip()
        if command_type:
            break
        print("command_type 不可為空白，請重新輸入。")

    parsed_commands, errors = parse_cmd_txt(src_file)
    if not parsed_commands:
        print("沒有可用的有效命令可轉換。")
        for err in errors:
            print(f"  - {err}")
        return

    grouped_data: dict[str, list[dict[str, str]]] = {}
    if dst_file.exists():
        try:
            with dst_file.open("r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                grouped_data = loaded
            else:
                print(f"警告: {dst_file} 最外層不是 JSON 物件，將以新結構覆寫。")
        except json.JSONDecodeError as exc:
            print(f"警告: {dst_file} JSON 格式無效（{exc}），將以新結構覆寫。")

    merge_mode = "replace"
    if command_type in grouped_data and grouped_data[command_type]:
        choice = (
            input(
                f"分類 '{command_type}' 已存在 {len(grouped_data[command_type])} 筆命令，"
                "要 [A]附加在後方 還是 [R]覆寫該分類？(預設 R): "
            )
            .strip()
            .lower()
        )
        if choice == "a":
            merge_mode = "append"

    if merge_mode == "append":
        grouped_data[command_type].extend(parsed_commands)
    else:
        grouped_data[command_type] = parsed_commands

    with dst_file.open("w", encoding="utf-8") as f:
        json.dump(grouped_data, f, ensure_ascii=False, indent=2)

    print(f"已更新 '{dst_file}' -> 分類 '{command_type}' 共 {len(grouped_data[command_type])} 筆命令。")
    if errors:
        print(f"略過 {len(errors)} 筆格式錯誤資料：")
        for err in errors:
            print(f"  - {err}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="將 [CommandName],[Command] 格式的 .txt 轉換為依 command_type 分組的 JSON。"
    )
    parser.add_argument(
        "txt_file",
        help="來源命令清單 .txt 檔案路徑（例如 headset_cmds.txt）",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="cmd_list.json",
        help="輸出的 JSON 檔案路徑（預設: cmd_list.json）",
    )
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    convert_to_grouped_json(
        txt_path=args.txt_file,
        json_path=args.output,
    )