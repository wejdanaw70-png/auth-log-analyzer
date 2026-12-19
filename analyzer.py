from collections import Counter
import re
from pathlib import Path

LOG_PATTERN = re.compile(r"Failed password .*? from (\d+\.\d+\.\d+\.\d+)")


def analyze_auth_log(log_path: str = "sample_auth.log", threshold: int = 3) -> None:
    path = Path(log_path)
    if not path.exists():
        print(f"الملف غير موجود: {log_path}")
        return

    failed_counts = Counter()
    total_lines = 0

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            match = LOG_PATTERN.search(line)
            if match:
                ip = match.group(1)
                failed_counts[ip] += 1

    print(f"تم فحص {total_lines} سطر من {log_path}\n")
    print("ملخص محاولات الدخول الفاشلة حسب IP:")
    for ip, count in failed_counts.most_common():
        status = "تنبيه: اشتباه Brute Force" if count >= threshold else "ضمن الحد"
        print(f"- {ip}: {count} محاولة ({status})")


if __name__ == "__main__":
    analyze_auth_log()
