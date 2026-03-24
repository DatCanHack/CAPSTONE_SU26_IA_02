import re
import os
import uuid
from datetime import datetime
from fpdf import FPDF
from fpdf.enums import XPos, YPos

# Import file call API của bạn
import Api_Call


class FalsePositivePDF(FPDF):
    def header(self):
        # Header: In đậm, Font lớn
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(34, 139, 34)  # Màu Xanh lá (Forest Green) để biểu thị False Positive (An toàn)
        self.cell(0, 10, 'False Positive Analysis Report', border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')
        self.ln(5)

    def footer(self):
        # Footer: Số trang
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(128, 128, 128)  # Màu xám
        self.cell(0, 10, f'Page {self.page_no()}', border=0, new_x=XPos.RIGHT, new_y=YPos.TOP, align='C')

    def chapter_section(self, label, content):
        # Hàm in từng mục (Label + Content)
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(0, 51, 102)  # Màu xanh đậm
        self.cell(0, 8, label, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='L')

        self.set_font('Helvetica', '', 10)
        self.set_text_color(0, 0, 0)  # Màu đen

        # Xử lý encode để tránh lỗi font với ký tự lạ
        clean_content = content.encode('latin-1', 'replace').decode('latin-1')
        self.multi_cell(0, 6, clean_content, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(3)  # Khoảng cách giữa các mục


def parse_and_generate_fp_report(text_response,source_filename):
    # 0. Kiểm tra đầu vào
    if not text_response:
        print("[!] Lỗi: Không nhận được phản hồi văn bản.")
        return None

    data = {}

    # --- 1. PARSING DATA (Logic linh hoạt) ---
    # Sử dụng Regex để bắt nội dung sau các từ khóa.
    # (?i): Không phân biệt hoa thường
    # .*?[:\s]+: Bỏ qua dấu hai chấm hoặc khoảng trắng thừa
    # (.*?): Lấy nội dung
    # (?=\n...|$): Dừng lại khi gặp xuống dòng và bắt đầu từ khóa mới hoặc hết văn bản

    # a. CWE Detail
    cwe_match = re.search(r'\*\*CWE Detail:\*\*\s*(.*?)(?=\n|$)', text_response, re.IGNORECASE)
    data['cwe'] = cwe_match.group(1).strip() if cwe_match else "Unknown CWE"

    # b. SAST Detail
    sast_match = re.search(r'\*\*SAST Detail:\*\*\s*(.*?)(?=\n|$)', text_response, re.IGNORECASE)
    data['sast'] = sast_match.group(1).strip() if sast_match else "N/A"

    # c. URL/Endpoint
    url_match = re.search(r'URL/Endpoint:\*\*\s*(.*?)(?=\n|$)', text_response, re.IGNORECASE)
    data['url'] = url_match.group(1).strip() if url_match else "Unknown Endpoint"

    # d. False Sink (Điểm báo lỗi sai)
    # Chấp nhận cả "False Sink", "False Synk" hoặc "Sink"
    sink_match = re.search(r'False S[iy]nk:\*\*\s*(.*?)(?=\n|$)', text_response, re.IGNORECASE)
    data['sink'] = sink_match.group(1).strip() if sink_match else "N/A"

    # e. Why False (Giải thích)
    why_match = re.search(r'Why False:\*\*\s*(.*)', text_response, re.IGNORECASE | re.DOTALL)
    # Nếu regex trên không bắt được (do xuống dòng), thử bắt hết phần còn lại
    data['why'] = why_match.group(1).strip() if why_match else "N/A"

    # --- 2. FILE NAMING ---
    # Trích xuất mã CWE ngắn gọn (VD: CWE-89) để đặt tên file
    cwe_short = "FP"  # Mặc định
    cwe_id_match = re.search(r"(CWE-\d+)", data['cwe'], re.IGNORECASE)
    if cwe_id_match:
        cwe_short = cwe_id_match.group(1).upper()

    unique_id = str(uuid.uuid4())[:8]
    timestamp = datetime.now().strftime("%Y%m%d")
    # Tên file format: FP_CWE-89_YYYYMMDD_ID.pdf
    filename = f"FP_{cwe_short}_{timestamp}_{unique_id}.pdf"
    base_name = os.path.splitext(source_filename)[0]
    output_dir = os.path.join(r"C:\tmp\FP\Report", base_name)
    os.makedirs(output_dir, exist_ok=True)
    file_path = os.path.join(output_dir, filename)

    # --- 3. GENERATE PDF ---
    try:
        pdf = FalsePositivePDF()
        pdf.add_page()

        # In thời gian scan
        pdf.set_font('Helvetica', '', 10)
        scan_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        pdf.cell(0, 6, f"Scan Date: {scan_time}", border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(5)

        # In các mục nội dung
        pdf.chapter_section("Vulnerability Type (CWE):", data['cwe'])
        pdf.chapter_section("Static Analysis (SAST) Finding:", data['sast'])
        pdf.chapter_section("Target Endpoint / Method:", data['url'])

        # Phần quan trọng nhất của False Positive
        pdf.chapter_section("Identified False Sink (Code Context):", data['sink'])

        # Đổi màu tiêu đề cho phần giải thích để nhấn mạnh
        pdf.set_text_color(34, 139, 34)  # Xanh lá
        pdf.chapter_section("Reason for False Positive Rejection:", data['why'])

        # Lưu file
        pdf.output(file_path)
        print(f"[SUCCESS] False Positive Report generated: {file_path}")

        # Debug console
        print(f"Debug -> Verdict: False Positive | CWE: {cwe_short}")
        return file_path

    except Exception as e:
        print(f"[ERROR] Failed to generate PDF: {e}")
        return None


# --- Main Execution ---
# if __name__ == "__main__":
#     print("--- Bắt đầu quy trình tạo báo cáo ---")
#
#     # 1. Gọi API để lấy nội dung
#     gemini_response = test_call_api.run_gemini()
#
#     # 2. Parse và tạo PDF
#     if gemini_response:
#         report_path = parse_and_generate_fp_report(gemini_response)
#     else:
#         print("[-] Quy trình bị hủy do lỗi API.")

