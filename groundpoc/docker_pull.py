# File: docker_pull.py
import os
import shutil
import stat
import docker
import git
import subprocess
import time


class AutoDeployer:
    def __init__(self, repo_url, deploy_folder="./sandbox_projects"):
        self.repo_url = repo_url
        self.repo_name = repo_url.split("/")[-1].replace(".git", "")
        self.deploy_path = os.path.join(deploy_folder, self.repo_name)
        self.target_url = None  # Biến lưu URL để dùng sau này

        try:
            self.docker_client = docker.from_env()
        except Exception:
            print("[-] Lỗi: Không kết nối được Docker. Hãy bật Docker Desktop!")
            raise

    def get_running_url_internal(self):
        """Hàm nội bộ tìm URL nếu container đang chạy"""
        project_name = self.repo_name.lower()
        containers = self.docker_client.containers.list()

        for container in containers:
            # Check container liên quan (tên hoặc label)
            is_related = (project_name in container.name) or \
                         (f"com.docker.compose.project={project_name}" in str(container.labels))

            if is_related:
                ports_map = container.attrs['NetworkSettings']['Ports']
                if ports_map:
                    for internal, mappings in ports_map.items():
                        if mappings:
                            host_port = mappings[0]['HostPort']
                            return f"http://localhost:{host_port}"
        return None

    def clone_repo(self):
        # LOGIC MỚI: Nếu thư mục đã tồn tại và có file, coi như đã clone rồi -> Skip
        if os.path.exists(self.deploy_path) and os.listdir(self.deploy_path):
            print(f"[*] Source code '{self.repo_name}' đã tồn tại. Bỏ qua Clone.")
            return True

        # Nếu chưa có thì mới dọn dẹp cũ và clone mới
        self.clean_old_files()
        print(f"[*] Đang clone repo: {self.repo_url}...")
        try:
            git.Repo.clone_from(self.repo_url, self.deploy_path)
            print("[+] Clone thành công!")
            return True
        except Exception as e:
            print(f"[-] Lỗi Clone: {e}")
            return False

    def clean_old_files(self):
        """Chỉ xóa khi thực sự cần clone lại từ đầu"""
        if os.path.exists(self.deploy_path):
            def on_rm_error(func, path, exc_info):
                os.chmod(path, stat.S_IWRITE)
                os.unlink(path)

            shutil.rmtree(self.deploy_path, onerror=on_rm_error)

    def run_docker_compose(self):
        compose_file = self.get_compose_file()
        if not compose_file: return False

        # LOGIC MỚI: Kiểm tra nếu đang chạy rồi thì restart nhẹ hoặc bỏ qua
        existing_url = self.get_running_url_internal()
        if existing_url:
            print(f"[*] Docker Compose đã chạy sẵn tại: {existing_url}")
            self.target_url = existing_url
            return True

        print("[*] Đang khởi chạy Docker Compose...")
        try:
            # up -d sẽ tự động recreate nếu cần, hoặc giữ nguyên nếu đã up
            subprocess.run(["docker", "compose", "up", "-d"], cwd=self.deploy_path, check=True, shell=True)
            time.sleep(3)  # Chờ khởi động

            # Lấy URL sau khi chạy
            self.target_url = self.get_running_url_internal()
            return True
        except Exception as e:
            print(f"[-] Lỗi Docker Compose: {e}")
            return False

    def get_compose_file(self):
        possible_files = ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]
        for filename in possible_files:
            filepath = os.path.join(self.deploy_path, filename)
            if os.path.exists(filepath): return filepath
        return None



    def get_dockerfile(self):
        """Hàm phụ: Tìm tên file Dockerfile chuẩn nhất"""
        # Ưu tiên 1: File chuẩn
        if os.path.exists(os.path.join(self.deploy_path, "Dockerfile")):
            return "Dockerfile"
        # Ưu tiên 2: Các biến thể (như Dockerfile_desktop)
        for file in os.listdir(self.deploy_path):
            if file.lower().startswith("dockerfile"):
                return file
        return None

    def pre_build_java(self):
        """
        Dùng Maven (Java 21) để build.
        Đã thêm phần in log chi tiết để debug lỗi Exit 1.
        """
        pom_path = os.path.join(self.deploy_path, "pom.xml")
        target_path = os.path.join(self.deploy_path, "target")

        # 1. Chỉ chạy nếu là Java project
        if not os.path.exists(pom_path): return True

        # 2. Nếu đã có file jar trong target -> bỏ qua
        if os.path.exists(target_path):
            for f in os.listdir(target_path):
                if f.endswith(".jar"): return True

        print(f"[*] Phát hiện WebGoat (Java 25 detected via Dockerfile).")
        print(f"[*] Đang chạy Maven Build với Java 21 (Tương thích tốt nhất)...")

        try:
            # SỬ DỤNG JAVA 21 (maven:3.9-eclipse-temurin-21)
            # Java 21 là bản LTS mới nhất, thường build được cả code Java 25 (nếu không dùng feature quá dị)
            container = self.docker_client.containers.run(
                image="maven:3.9-eclipse-temurin-21",
                command="mvn clean package -DskipTests",
                volumes={os.path.abspath(self.deploy_path): {'bind': '/app', 'mode': 'rw'}},
                working_dir='/app',
                detach=True  # Chạy ngầm để lấy log
            )

            # --- QUAN TRỌNG: IN LOG RA MÀN HÌNH ---
            # Để xem nó đang tải đến đâu, hoặc lỗi gì
            print("--- MAVEN LOGS START ---")
            for line in container.logs(stream=True):
                print(f"[Maven] {line.decode().strip()}")
            print("--- MAVEN LOGS END ---")

            result = container.wait()
            container.remove()

            if result['StatusCode'] == 0:
                print("[+] Maven Build thành công!")
                return True
            else:
                print(f"[-] LỖI: Maven Build thất bại (Code {result['StatusCode']}).")
                print("    -> Hãy đọc log ở trên để xem thiếu thư viện gì.")
                return False

        except Exception as e:
            print(f"[-] Exception: {e}")
            return False

    def build_and_run_dockerfile(self):
        """
        Build và Run Dockerfile với khả năng TỰ ĐỘNG DÒ PORT.
        Không cần hardcode 80 hay 8080 nữa.
        """

        # 1. Check xem đã chạy chưa
        existing_url = self.get_running_url_internal()
        if existing_url:
            print(f"[*] Container đã chạy sẵn tại: {existing_url}")
            self.target_url = existing_url
            return True
        self.pre_build_java()
        # 2. Tìm file Dockerfile
        dockerfile_name = self.get_dockerfile()
        if not dockerfile_name:
            print("[-] Lỗi: Không tìm thấy file Dockerfile nào.")
            return False

        print(f"[*] Tìm thấy file build: {dockerfile_name}")
        image_tag = f"sandbox_{self.repo_name.lower()}:latest"

        try:
            # 3. BUILD IMAGE
            print(f"[*] Đang build Image (Log stream)...")
            build_logs = self.docker_client.api.build(
                path=self.deploy_path,
                dockerfile=dockerfile_name,
                tag=image_tag,
                rm=True,
                decode=True
            )

            for chunk in build_logs:
                if 'stream' in chunk and chunk['stream'].strip():
                    print(f"   [Build] {chunk['stream'].strip()}")
                if 'error' in chunk:
                    print(f"[-] Lỗi Build: {chunk['error']}")
                    return False
            print("[+] Build Image thành công!")

            # 4. --- LOGIC MỚI: TỰ ĐỘNG LẤY PORT TỪ IMAGE CONFIG ---
            # Sau khi build xong, ta xem Image đó "hứa" sẽ mở cổng nào
            image_info = self.docker_client.images.get(image_tag)
            exposed_ports = image_info.attrs['Config'].get('ExposedPorts', {})
            # exposed_ports sẽ có dạng: {'8080/tcp': {}, '9090/tcp': {}}

            ports_config = {}
            if exposed_ports:
                print(f"[*] Phát hiện Image expose các ports: {list(exposed_ports.keys())}")
                # Map tất cả các port đó ra port ngẫu nhiên (None)
                for port in exposed_ports:
                    ports_config[port] = None
            else:
                # Fallback: Nếu Dockerfile quên EXPOSE, ta đoán mò các port phổ biến
                print("[!] Image không EXPOSE port nào. Đang thử map các port phổ biến...")
                common_ports = ['80/tcp', '8080/tcp', '3000/tcp', '5000/tcp', '8000/tcp']
                for port in common_ports:
                    ports_config[port] = None

            # 5. Dọn dẹp container cũ
            container_name = f"sandbox_cnt_{self.repo_name.lower()}"
            try:
                old = self.docker_client.containers.get(container_name)
                old.stop()
                old.remove()
            except:
                pass

            # 6. RUN CONTAINER
            print(f"[*] Đang khởi chạy với config ports: {ports_config}")
            container = self.docker_client.containers.run(
                image_tag,
                detach=True,
                ports=ports_config,  # Truyền cấu hình port động vào đây
                name=container_name,
                publish_all_ports=True  # Option này giúp map tất cả port EXPOSE ra ngoài
            )

            # Chờ ứng dụng khởi động
            print("[*] Đang chờ ứng dụng khởi động (5s)...")
            time.sleep(5)
            container.reload()

            # 7. LẤY URL KẾT QUẢ
            # Duyệt qua các port đã map để tìm ra port web (thường là cái đầu tiên)
            ports_map = container.attrs['NetworkSettings']['Ports']

            # ports_map example: {'8080/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '32768'}]}
            if ports_map:
                for internal_port, mappings in ports_map.items():
                    if mappings:
                        host_port = mappings[0]['HostPort']
                        self.target_url = f"http://localhost:{host_port}"

                        # In ra cho người dùng biết
                        print(f"✅ Mapping thành công: {internal_port} -> {self.target_url}")

                        # Ưu tiên: Nếu map được nhiều port, ưu tiên port 80/8080/3000 làm URL chính
                        if internal_port in ['80/tcp', '8080/tcp', '443/tcp']:
                            # Nếu tìm thấy port web chuẩn thì return luôn, không cần tìm tiếp
                            return True

                # Nếu chạy hết vòng lặp mà chưa return (tức là map được port lạ như 9090)
                # thì lấy đại cái cuối cùng làm target_url
                if self.target_url:
                    return True

            print("[-] Container chạy nhưng không map được Port nào ra ngoài.")
            return False

        except Exception as e:
            print(f"[-] Exception: {e}")
            return False

    def deploy(self):
        """Hàm chính để gọi từ Main"""
        if not self.clone_repo(): return None

        success = False
        if self.get_compose_file():
            success = self.run_docker_compose()
        elif os.path.exists(os.path.join(self.deploy_path, "Dockerfile")):
            success = self.build_and_run_dockerfile()  # Nhớ update hàm này return url hoặc gán self.target_url

        if success and self.target_url:
            print(f"✅ Target sẵn sàng tại: {self.target_url}")
            return self.target_url
        else:
            print("❌ Deploy thất bại.")
            return None

    def stop_resources(self):
        """Hàm dùng để Stop container khi tool chạy xong"""
        print(f"[*] Đang dọn dẹp tài nguyên cho {self.repo_name}...")

        # 1. TRƯỜNG HỢP DOCKER COMPOSE
        if self.get_compose_file():
            try:
                # Dùng 'down' thay vì 'stop' để xóa sạch cả network và container
                subprocess.run(["docker", "compose", "down"], cwd=self.deploy_path, shell=True, check=False)
                print("[v] Đã dừng và xóa Docker Compose.")
                return  # Nếu là compose thì xong việc, thoát luôn
            except Exception as e:
                print(f"[-] Lỗi khi dừng Compose: {e}")

        # 2. TRƯỜNG HỢP CONTAINER LẺ (Dockerfile)
        # Tên container phải khớp với logic trong hàm build_and_run_dockerfile
        container_name = f"sandbox_cnt_{self.repo_name.lower()}"

        try:
            # Tìm container theo tên
            container = self.docker_client.containers.get(container_name)

            # Nếu container đang chạy thì stop
            if container.status == 'running':
                print(f"[*] Đang dừng container: {container_name}...")
                container.stop()

            # Xóa container
            #container.remove()
            #print(f"[v] Đã xóa container: {container_name}")

        except Exception as e:
            # Bắt lỗi nếu container không tồn tại (404 Not Found)
            # Đây là điều bình thường nếu container chưa từng được tạo
            msg = str(e)
            if "404" in msg or "No such container" in msg:
                print(f"[*] Container {container_name} không tồn tại hoặc đã được xóa trước đó.")
            else:
                print(f"[-] Lỗi khi dừng container lẻ: {e}")