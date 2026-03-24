from google import genai
import prompt_engineer
import os
MY_API_KEY = "AIzaSyCLjp_zFqdewYrNynflRb2uYGMDbDQo7Fk"

client = genai.Client(api_key=MY_API_KEY)

def run_gemini():
    try:
        print("Đang gửi yêu cầu đến Gemini...")
        project_name = "WebGoat" # dynamic input
        file_name = "sqli_test_abc.json"
        file_path = r"C:\tmp\result\sqli_test_abc.json"
        target_url = "http://127.0.0.1:63072/"
        database_name = "JDBC hybernate execution" #dynamic inout

        uploaded_file = client.files.upload(file=file_path)
        response = client.models.generate_content(
            model="gemini-3-flash-preview",  # Hiện tại chưa có gemini-3, đây là bản mới nhất
            contents=[
                uploaded_file,
                prompt_engineer.sqli_prompt(project_name, target_url, file_name, database_name)
            ],
        )

        print(response.text)
        print("\n---------------------End---------------------\n")
        return response.text

    except Exception as e:
        print(f"\nCó lỗi xảy ra: {e}")

if __name__ == "__main__":
    raw_text = run_gemini()