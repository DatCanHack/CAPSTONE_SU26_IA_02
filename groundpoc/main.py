import os
import concurrent.futures
# Import các module của bạn
import True_Positive_Report
import True_Positive_PoC
import False_Positive_Report
import Api_Call
import PoC_Validator
import docker_pull

GIT_REPO_URL = "https://github.com/WebGoat/WebGoat.git"
SAST_RESULT_DIR = r"C:\tmp\result"  # Đường dẫn chứa file json output
MAX_K = 5  # Số lần thử tối đa cho PoC Validator


def main():
    # 1. Khởi tạo đối tượng Deployer
    deployer = docker_pull.AutoDeployer(GIT_REPO_URL)
    target_url = None

    print("\n--- BẮT ĐẦU QUY TRÌNH ---\n")

    try:
        # --- BƯỚC 1: DỰNG DOCKER (Chạy 1 lần duy nhất) ---
        print("[*] Đang khởi chạy Docker Container...")
        with concurrent.futures.ThreadPoolExecutor() as executor:
            future_docker = executor.submit(deployer.deploy)
            target_url = future_docker.result()  # Đợi Docker chạy xong để lấy URL

        if not target_url:
            print("[-] Lỗi: Không thể khởi chạy Docker. Dừng chương trình.")
            return

        if not os.path.exists(SAST_RESULT_DIR):
            print(f"[-] Thư mục không tồn tại: {SAST_RESULT_DIR}")
            return

        # Lấy danh sách tất cả file .json
        json_files = [f for f in os.listdir(SAST_RESULT_DIR) if f.endswith('.json')]

        if not json_files:
            print("[-] Không tìm thấy file .json nào trong thư mục result.")
        else:
            print(f"[*] Tìm thấy {len(json_files)} file cần xử lý.")

        # Vòng lặp xử lý từng file
        for index, file_name in enumerate(json_files):
            file_path = os.path.join(SAST_RESULT_DIR, file_name)
            print(f"\n[{index + 1}/{len(json_files)}] Đang xử lý file: {file_name} ...")

            try:
                # --- BƯỚC 3: GỌI GEMINI ANALYSIS ---
                vul_detect = file_name.split('_')[0].lower()
                gemini_response = Api_Call.run_gemini(vul_detect, file_name, target_url, file_path)

                # --- BƯỚC 4: XỬ LÝ KẾT QUẢ & REPORT ---
                if gemini_response:
                    print(f"    -> Đã nhận phản hồi từ Gemini cho {file_name}")

                    if "**True Positive**" in gemini_response:
                        print("    [+] Phát hiện True Positive -> Tạo Report & PoC")

                        True_Positive_Report.parse_and_generate_report(gemini_response, file_name)

                        # --- BƯỚC 5: VÒNG LẶP VALIDATE & TỰ ĐỘNG SỬA LỖI (K=5) ---
                        error_history = []

                        for k in range(1, MAX_K + 1):
                            print(f"    [*] Đang chạy Validator... (Lần thử {k}/{MAX_K})")

                            # CẦN ĐẢM BẢO: PoC_Validator.main trả về 2 giá trị (trạng thái, chi tiết lỗi)
                            is_success, error_stack = PoC_Validator.main(file_name)

                            if is_success:
                                print(f"    [+] PoC chạy thành công ở lần thử thứ {k}!")
                                break  # Thoát vòng lặp retry nếu thành công

                            print(f"    [-] PoC Fail ở lần thử thứ {k}.")

                            if k == MAX_K:
                                print(f"    [!] Đã đạt giới hạn {MAX_K} lần thử. Bỏ qua việc sửa PoC cho file này.")
                                break

                            # Chuẩn bị dữ liệu gửi lại cho LLM
                            if error_stack and error_stack.strip():
                                error_history.append(f"Lần {k} Error:\n{error_stack}")
                                retry_prompt = (
                                    f"The previous PoC failed with the following error call stack:\n{error_stack}\n"
                                    "Please analyze the error carefully and provide a FIXED, working PoC script."
                                )
                            else:
                                error_history.append(f"Lần {k} Error: Silent failure (No error stack).")
                                retry_prompt = (
                                    "The previous PoC failed silently or did not trigger the vulnerability as expected. "
                                    "There is no error stack. Please critically re-examine the target structure, "
                                    "bypass WAF/filters if any, and write a completely improved and highly robust PoC prompt."
                                )

                            print("    [*] Đang gửi Error Stack cho LLM để tái tạo PoC mới...")

                            # CẦN ĐẢM BẢO: Api_Call có hàm run_gemini_retry hỗ trợ nhận lịch sử lỗi
                            gemini_retry_response = Api_Call.run_gemini(
                                vul_detect,
                                file_name,
                                target_url,
                                file_path,
                                error_history,
                                retry_prompt
                            )

                            if gemini_retry_response:
                                print("    [+] Đã nhận PoC mới từ LLM, đang ghi đè và chuẩn bị thử lại...")
                                # Ghi đè file PoC cũ bằng nội dung mới
                                True_Positive_PoC.extract_and_save_poc(gemini_retry_response, file_name)
                            else:
                                print("    [-] LLM không phản hồi trong quá trình retry. Dừng validate file này.")
                                break
                        # --- KẾT THÚC BƯỚC 5 ---

                    elif "**False Positive**" in gemini_response:
                        print("    [-] False Positive -> Log report.")
                        False_Positive_Report.parse_and_generate_fp_report(gemini_response, file_name)
                    else:
                        print("    [?] Gemini trả về kết quả không xác định (Header không khớp).")
                else:
                    print("    [-] Gemini không trả về dữ liệu.")

            except Exception as e:
                print(f"    [!] Lỗi khi xử lý file {file_name}: {e}")
                continue  # Bỏ qua file lỗi, chạy tiếp file sau

    finally:
        # --- BƯỚC 6: DỌN DẸP (Luôn chạy dù có lỗi hay không) ---
        print("\n--- HOÀN THÀNH TẤT CẢ TÁC VỤ ---\n")
        print("[*] Đang dừng và xóa Docker Container...")
        if 'deployer' in locals():
            deployer.stop_resources()
        print("--- KẾT THÚC CHƯƠNG TRÌNH ---")


if __name__ == "__main__":
    main()