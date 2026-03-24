from google import genai
import prompt_engineer
import os

# Set biến môi trường hệ thống: export GEMINI_API_KEY="AIzaSy..."
MY_API_KEY = os.environ.get("GEMINI_API_KEY", "AIzaSyCLjp_zFqdewYrNynflRb2uYGMDbDQo7Fk")

client = genai.Client(api_key=MY_API_KEY)


def get_base_prompt(vul_detect, file_name, target_url):
    """Hàm phụ trợ lấy prompt gốc"""
    project_name = "WebGoat"
    database_name = "JDBC hybernate execution"
    vul_type = vul_detect.lower().strip()

    match vul_type:
        case "sqli":
            return prompt_engineer.sqli_prompt(project_name, target_url, file_name, database_name)
        case "xss":
            return prompt_engineer.xss_prompt(project_name, target_url, file_name)
        case "oscmdi":
            return prompt_engineer.oscmdi_prompt(project_name, target_url, file_name)
        case _:
            return None


def run_gemini(vul_detect, file_name, target_url, file_path, error_history=None, retry_prompt=None):
    """
    Hàm gọi Gemini dùng chung cho cả Lần 1 (Tạo mới) và Lần 2+ (Retry sửa lỗi).
    Nếu error_history rỗng/None -> Gọi lần 1.
    Nếu error_history có dữ liệu -> Ghép prompt để gọi Retry.
    """
    try:
        # Xác định xem đây là lần chạy đầu hay lần retry
        is_retry = bool(error_history and len(error_history) > 0)

        if is_retry:
            print(f"[*] Đang gửi yêu cầu RETRY sửa lỗi cho {file_name} đến Gemini...")
        else:
            print(f"[*] Đang gửi yêu cầu phân tích TẠO MỚI {file_name} đến Gemini...")

        # 1. Lấy prompt gốc
        base_prompt = get_base_prompt(vul_detect, file_name, target_url)
        if not base_prompt:
            print(f"[-] Loại lỗ hổng không xác định: {vul_detect}")
            return None

        # 2. Quyết định nội dung Prompt gửi đi
        if is_retry:
            history_text = "\n".join(error_history)
            final_prompt = (
                f"Here is the ORIGINAL objective and context:\n"
                f"--- ORIGINAL PROMPT ---\n{base_prompt}\n-----------------------\n\n"
                f"However, the previous PoC code you generated FAILED during execution.\n"
                f"Here is the execution history and error stack traces across attempts:\n"
                f"--- ERROR HISTORY ---\n{history_text}\n---------------------\n\n"
                f"YOUR TASK:\n{retry_prompt}\n"
                f"Please ensure the new Python code addresses these specific errors."
            )
        else:
            final_prompt = base_prompt

        # 3. Gọi API
        uploaded_file = client.files.upload(file=file_path)

        response = client.models.generate_content(
            model="gemini-3-flash-preview",
            contents=[
                uploaded_file,
                final_prompt
            ],
        )
        return response.text

    except Exception as e:
        print(f"\n[!] Có lỗi xảy ra trong run_gemini: {e}")
        return None

# if __name__ == "__main__":
#     raw_text = run_gemini()