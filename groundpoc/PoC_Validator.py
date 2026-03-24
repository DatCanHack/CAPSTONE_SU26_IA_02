import os
import time
import shutil
import subprocess
import glob

# --- CẤU HÌNH ĐƯỜNG DẪN ---
BASE_DIR = r"C:\tmp\TP\PoC\\"
REAL_POC_DIR = os.path.join(BASE_DIR, r"..\Real_PoC")
POOR_POC_DIR = os.path.join(BASE_DIR, r"..\Poor_PoC")
SUCCESS_KEYWORD = "SUCCESS"


def setup_directories():
    """Tạo các thư mục đích nếu chưa tồn tại"""
    if not os.path.exists(REAL_POC_DIR):
        os.makedirs(REAL_POC_DIR)
    if not os.path.exists(POOR_POC_DIR):
        os.makedirs(POOR_POC_DIR)


def validate_poc(file_path, file_name):
    """
    Thực thi file PoC và trả về (is_success, error_stack)
    """
    print(f"[*] Đang kiểm tra: {file_name} ...", end=" ", flush=True)

    try:
        # Chạy file PoC bằng python3 (Lưu ý: Trên Windows đôi khi lệnh chuẩn là 'python')
        result = subprocess.run(
            ["python3", file_path],
            check=True,
            capture_output=True,
            text=True,
            errors='ignore',
            timeout=20
        )

        output_log = result.stdout.upper()

        # --- LOGIC QUYẾT ĐỊNH ---
        if SUCCESS_KEYWORD in output_log:
            print(f"=> [TÌM THẤY '{SUCCESS_KEYWORD}'] Move to Real_PoC")
            shutil.move(file_path, os.path.join(REAL_POC_DIR, file_name))
            return True, None
        else:
            print(f"=> [KHÔNG THẤY TỪ KHÓA] Move to Poor_PoC")
            shutil.move(file_path, os.path.join(POOR_POC_DIR, file_name))

            # Khởi tạo error_stack báo cho LLM biết code chạy được nhưng sai logic
            error_stack = (
                f"The script executed without crashing, but the keyword '{SUCCESS_KEYWORD}' was not found in the output. "
                f"Standard Output was:\n{result.stdout}\n"
                f"Standard Error was:\n{result.stderr}\n"
                "Please fix the payload or target logic."
            )
            return False, error_stack

    except subprocess.TimeoutExpired:
        print(f"-> Timeout (>20s). Coi như thành công. => Move to Real_PoC")
        shutil.move(file_path, os.path.join(REAL_POC_DIR, file_name))
        return True, None

    except subprocess.CalledProcessError as e:
        print(f"=> [LỖI CODE] Script bị crash. Move to Poor_PoC")
        # File lỗi vẫn move về Poor_PoC (LLM sẽ gen file mới đè lên thư mục gốc ở lần lặp sau)
        shutil.move(file_path, os.path.join(POOR_POC_DIR, file_name))

        # Bắt Traceback lỗi từ e.stderr
        error_stack = e.stderr if e.stderr else e.stdout
        if not error_stack:
            error_stack = f"Process exited with code {e.returncode} but no error message was captured."
        return False, error_stack

    except Exception as e:
        print(f"=> [LỖI HỆ THỐNG] {e}")
        # Bắt các lỗi khác của hệ thống (file locked, permission denied...)
        return False, str(e)


def main(source_filename):
    """
    Tìm file PoC, gọi validate và trả về kết quả cho vòng lặp Retry.
    """
    setup_directories()

    base_name = os.path.splitext(source_filename)[0]
    output_dir = os.path.join(BASE_DIR, base_name)
    search_path = os.path.join(output_dir, "*.py")
    files = glob.glob(search_path)

    if not files:
        err_msg = f"Không tìm thấy file PoC nào trong thư mục {output_dir}."
        print(err_msg)
        return False, err_msg

    print(f"Tìm thấy {len(files)} file PoC. Bắt đầu validate...\n")

    last_error = ""

    # Duyệt qua các file PoC tìm được
    for file_path in files:
        file_name = os.path.basename(file_path)
        is_success, error_stack = validate_poc(file_path, file_name)

        if is_success:
            print("\n--- HOÀN TẤT QUÁ TRÌNH VALIDATE (THÀNH CÔNG) ---")
            return True, None  # Có 1 file thành công là tính pass luôn
        else:
            last_error = error_stack  # Lưu lại lỗi để trả về

    print("\n--- HOÀN TẤT QUÁ TRÌNH VALIDATE (THẤT BẠI) ---")
    return False, last_error  # Trả về False kèm theo error_stack của file cuối cùng

# if __name__ == "__main__":
#     main("sqli_example.json")