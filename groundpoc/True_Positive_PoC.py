import os
import re
import uuid
from datetime import datetime


# Thêm tham số source_filename (ví dụ: 'sqli_test.json')
def extract_and_save_poc(text, source_filename):
    """
    Trích xuất code PoC từ phản hồi Gemini và lưu vào folder tương ứng với tên file input.
    Path: C:\\tmp\\PoC\\<tên_file_input>\\<CWE>_... .py
    """
    base_name = os.path.splitext(source_filename)[0]

    # Tạo đường dẫn dynamic: C:\tmp\PoC\sqli_test
    output_dir = os.path.join(r"C:\tmp\TP\PoC", base_name)
    os.makedirs(output_dir, exist_ok=True)

    # --- BƯỚC 2: TRÍCH XUẤT CWE ID (Logic cũ giữ nguyên) ---
    cwe_match = re.search(r'CWE:\s*(CWE-\d+)', text)
    if cwe_match:
        cwe_short = cwe_match.group(1)
    else:
        cwe_short = "VULN"

    # --- BƯỚC 3: TRÍCH XUẤT CODE PYTHON (Logic cũ giữ nguyên) ---
    poc_content = None
    try:
        # Regex tìm block code python
        pattern = r"```python\s+(.*?)```"
        code_match = re.search(pattern, text, re.DOTALL)

        if code_match:
            poc_content = code_match.group(1).strip()
        else:
            # Fallback tìm import
            pattern_fallback = r"(import\s+requests.*)"
            code_match_fallback = re.search(pattern_fallback, text, re.DOTALL)
            if code_match_fallback:
                poc_content = code_match_fallback.group(1).strip()
    except Exception as e:
        print(f"[-] Lỗi Regex PoC: {e}")
        return None

    if not poc_content:
        print(f"[-] Không tìm thấy code PoC trong phản hồi của {source_filename}.")
        return None

    # --- BƯỚC 4: TẠO TÊN FILE VÀ GHI ---
    unique_id = str(uuid.uuid4())[:8]
    timestamp = datetime.now().strftime("%Y%m%d")

    # Tên file: CWE-89_20240101_abcd1234.py
    filename = f"{cwe_short}_{timestamp}_{unique_id}.py"
    file_path = os.path.join(output_dir, filename)

    try:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(poc_content)

        print(f"[+] [PoC] Đã lưu tại: {file_path}")
        return file_path  # Trả về đường dẫn để Validator sử dụng sau này
    except Exception as e:
        print(f"[-] Lỗi khi ghi file PoC: {e}")
        return None


#Chạy hàm
# if __name__ == "__main__":
#     raw_text = Api_Call.run_gemini()
#     extract_and_save_poc(raw_text)