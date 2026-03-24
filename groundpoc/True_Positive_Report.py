import re
import os
import uuid
from datetime import datetime
from fpdf import FPDF
from fpdf.enums import XPos, YPos

# Import file call API của bạn
import Api_Call


class VulnReportPDF(FPDF):
    def header(self):
        # Header của mỗi trang PDF
        self.set_font('Helvetica', 'B', 12)
        # Sửa lỗi ln=1 -> new_x, new_y
        self.cell(0, 10, 'Automated Vulnerability Report', border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')
        self.ln(5)

    def footer(self):
        # Footer đánh số trang
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        # Sửa lỗi ln=0 -> new_x, new_y
        self.cell(0, 10, f'Page {self.page_no()}', border=0, new_x=XPos.RIGHT, new_y=YPos.TOP, align='C')

    def chapter_title(self, label, content):
        # Hàm in tiêu đề mục (VD: CWE, URL)
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(0, 0, 128)  # Màu xanh Navy

        # Sửa lỗi ln=1
        self.cell(0, 10, label, border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='L')

        self.set_font('Helvetica', '', 10)
        self.set_text_color(0, 0, 0)  # Màu đen

        # In nội dung, tự động xuống dòng sau khi in xong
        self.multi_cell(0, 6, content, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(3)

    def code_block(self, code):
        # Tiêu đề mục PoC
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(128, 0, 0)  # Màu đỏ đậm
        self.cell(0, 10, "Proof of Concept (PoC Script):", border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='L')

        # Nội dung code
        self.set_font('Courier', '', 9)
        self.set_fill_color(240, 240, 240)  # Màu nền xám nhạt
        self.set_text_color(0, 0, 0)

        # Multi_cell với fill=True
        self.multi_cell(0, 5, code, border=1, align='L', fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def parse_and_generate_report(text_response, source_filename):
    # 0. Kiểm tra an toàn: Nếu API trả về None thì dừng ngay
    if not text_response:
        print("[!] Lỗi: Không nhận được phản hồi văn bản (text_response is None).")
        return None

    data = {}

    # 1. PARSING DATA (Regex cải tiến: Dừng khi gặp xuống dòng hoặc từ khóa tiếp theo)

    # Tìm CWE
    # Logic: Tìm sau "CWE:" cho đến khi gặp xuống dòng hoặc cụm từ "SAST Detail"
    cwe_match = re.search(r'CWE Detail:\*\*\s*(.*?)(?=\n|SAST Detail|$)', text_response, re.IGNORECASE)
    data['cwe'] = cwe_match.group(1).strip() if cwe_match else "Unknown CWE"

    # Tìm SAST Detail
    sast_match = re.search(r'SAST Detail:\*\*\s*(.*?)(?=\n|URL/Endpoint|$)', text_response, re.DOTALL | re.IGNORECASE)
    data['sast'] = sast_match.group(1).strip() if sast_match else "No details provided"

    # Tìm URL
    url_match = re.search(r'URL/Endpoint:\*\*\s*(.*?)(?=\n|$)', text_response, re.IGNORECASE)
    data['url'] = url_match.group(1).strip() if url_match else "Unknown Endpoint"

    # Tìm PoC (Ưu tiên Markdown block)
    pattern = r"```python\s+(.*?)```"
    poc_match = re.search(pattern, text_response, re.DOTALL)

    # Fallback: Nếu không thấy markdown, thử tìm từ khóa import
    if not poc_match:
        poc_match = re.search(r"(import\s+requests.*)", text_response, re.DOTALL)

    data['poc'] = poc_match.group(1).strip() if poc_match else "# No PoC provided"

    # 2. FILE NAMING
    cwe_short = data['cwe'].split(' ')[0].replace(':', '').replace(',', '') # cần sửa file name trung file name của bug lấy từ sast
    if not cwe_short.startswith("CWE"): cwe_short = "VULN"

    unique_id = str(uuid.uuid4())[:8]
    timestamp = datetime.now().strftime("%Y%m%d")
    filename = f"{cwe_short}_{timestamp}_{unique_id}.pdf"
    base_name = os.path.splitext(source_filename)[0]
    output_dir = os.path.join(r"C:\tmp\TP\Report", base_name)
    os.makedirs(output_dir, exist_ok=True)
    file_path = os.path.join(output_dir, filename)

    # 3. GENERATE PDF
    try:
        pdf = VulnReportPDF()
        pdf.add_page()

        # In thông tin ngày scan (Sửa font Arial -> Helvetica)
        pdf.set_font('Helvetica', '', 10)
        scan_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        pdf.cell(0, 6, f"Scan Date: {scan_time}", border=0, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(5)

        # In các phần nội dung
        pdf.chapter_title("Vulnerability Identification (CWE):", data['cwe'])
        pdf.chapter_title("Target Endpoint:", data['url'])
        pdf.chapter_title("Static Analysis (SAST) Details:", data['sast'])
        pdf.ln(5)

        # In Code
        pdf.code_block(data['poc'])

        # Lưu file
        pdf.output(file_path)
        print(f"[SUCCESS] Report generated: {file_path}")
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
#         report_path = parse_and_generate_report(gemini_response)
#     else:
#         print("[-] Quy trình bị hủy do lỗi API.")