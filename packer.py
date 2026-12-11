import os
import sys
import json
import zipfile
import subprocess
import shutil
import zstandard
import urllib.request
import re
import base64
import crypto_engine
from PyQt6.QtCore import Qt, pyqtSignal, QThread, QTimer, QUrl
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QProgressBar, QTextEdit,
    QFileDialog, QMessageBox, QFrame, QTableWidget, QTableWidgetItem,
    QHeaderView, QSplitter, QDialog, QComboBox, QCheckBox, QGridLayout
)
from PyQt6.QtGui import QColor, QImage, QPixmap, QTransform, QDesktopServices
if getattr(sys, 'frozen', False):
    PRESETS_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    PRESETS_DIR = os.path.dirname(os.path.abspath(__file__))
PRESETS_FILE = os.path.normpath(os.path.join(PRESETS_DIR, "presets.json"))


class DropZone(QFrame):
    files_dropped = pyqtSignal(list)
    clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setObjectName("dropZone")
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(10)

        self.icon_label = QLabel("📥", self)
        self.icon_label.setStyleSheet("font-size: 56px; color: #64748b;")
        layout.addWidget(self.icon_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.text_label = QLabel("ลากไฟล์หรือโฟลเดอร์ม็อดมาวางตรงนี้", self)
        self.text_label.setStyleSheet("font-size: 15px; font-weight: bold; color: #94a3b8; font-family: 'Segoe UI', system-ui;")
        layout.addWidget(self.text_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.subtext_label = QLabel("หรือคลิกเพื่อเลือกไฟล์...", self)
        self.subtext_label.setStyleSheet("font-size: 12px; color: #64748b; font-family: 'Segoe UI', system-ui;")
        layout.addWidget(self.subtext_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.setFrameStyle(QFrame.Shape.StyledPanel | QFrame.Shadow.Sunken)
        self.setStyleSheet("""
            #dropZone {
                border: 2px dashed #334155;
                border-radius: 10px;
                background-color: #0f172a;
            }
        """)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet("""
                #dropZone {
                    border: 2px dashed #00f0ff;
                    border-radius: 10px;
                    background-color: #1e293b;
                }
            """)

    def dragLeaveEvent(self, event):
        self.setStyleSheet("""
            #dropZone {
                border: 2px dashed #334155;
                border-radius: 10px;
                background-color: #0f172a;
            }
        """)

    def dropEvent(self, event):
        self.setStyleSheet("""
            #dropZone {
                border: 2px dashed #334155;
                border-radius: 10px;
                background-color: #0f172a;
            }
        """)
        urls = event.mimeData().urls()
        file_paths = []
        for url in urls:
            file_paths.append(os.path.normpath(url.toLocalFile()))
        if file_paths:
            self.files_dropped.emit(file_paths)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()


class CompileWorker(QThread):
    status_update = pyqtSignal(str)
    compile_complete = pyqtSignal(bool, str)

    def __init__(self, script_path, output_dir):
        super().__init__()
        self.script_path = script_path
        self.output_dir = output_dir

    def run(self):
        try:
            self.status_update.emit("กำลังตรวจสอบโปรแกรม PyInstaller...")
            # ตรวจสอบเวอร์ชันของ PyInstaller
            subprocess.run([sys.executable, "-m", "PyInstaller", "--version"], capture_output=True, check=True, shell=False)

            self.status_update.emit("กำลังคอมไพล์ตัวติดตั้งหลักด้วย PyInstaller...")
            
            icon_path = os.path.join(os.path.dirname(self.script_path), "resources", "icon.ico")
            version_file = os.path.join(os.path.dirname(self.script_path), "version_extractor.txt")
            cmd = [
                sys.executable,
                "-m",
                "PyInstaller",
                "--noconsole",
                "--onefile",
                f"--distpath={self.output_dir}",
                "--clean",
            ]
            if os.path.exists(icon_path):
                cmd.append(f"--icon={icon_path}")
            if os.path.exists(version_file):
                cmd.append(f"--version-file={version_file}")
            cmd.append(self.script_path)
            
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                shell=False
            )
            
            while True:
                line = process.stdout.readline()
                if not line and process.poll() is not None:
                    break
                if line:
                    clean_line = line.strip()
                    if clean_line:
                        self.status_update.emit(clean_line[:80])
            
            return_code = process.poll()
            
            # ทำความสะอาดโฟลเดอร์ build และไฟล์ spec
            self.status_update.emit("กำลังทำความสะอาดไฟล์ชั่วคราว...")
            current_dir = os.getcwd()
            build_temp_dir = os.path.join(current_dir, "build")
            spec_file = os.path.join(current_dir, "extractor.spec")
            
            if os.path.exists(build_temp_dir):
                try:
                    shutil.rmtree(build_temp_dir)
                except Exception:
                    pass
            if os.path.exists(spec_file):
                try:
                    os.remove(spec_file)
                except Exception:
                    pass

            if return_code == 0:
                target_exe = os.path.join(self.output_dir, "extractor.exe")
                if os.path.exists(target_exe):
                    self.compile_complete.emit(True, "คอมไพล์ตัวติดตั้งหลักสำเร็จ")
                else:
                    self.compile_complete.emit(False, "ไม่พบไฟล์ผลลัพธ์จาก PyInstaller")
            else:
                self.compile_complete.emit(False, f"PyInstaller ทำงานล้มเหลวด้วยรหัสข้อผิดพลาด: {return_code}")
                
        except subprocess.CalledProcessError:
            self.compile_complete.emit(False, "ไม่พบโปรแกรม PyInstaller ในระบบ กรุณาติดตั้งโดยพิมพ์ 'pip install pyinstaller'")
        except Exception as e:
            self.compile_complete.emit(False, f"เกิดข้อผิดพลาดในการคอมไพล์: {str(e)}")


class PackInstallerWorker(QThread):
    status_update = pyqtSignal(str)
    pack_complete = pyqtSignal(bool, str)

    def __init__(self, mod_name, steam_pattern, file_items, output_path, extractor_stub_path, comp_level, anti_piracy_enabled, steam_app_id, store_url, widget_theme, widget_show_price, widget_show_desc, widget_flip_image, anti_piracy_level="strict", source_game_dir="", do_backup=True):
        super().__init__()
        self.mod_name = mod_name
        self.steam_pattern = steam_pattern
        self.file_items = file_items
        self.output_path = output_path
        self.extractor_stub_path = extractor_stub_path
        self.comp_level = comp_level
        self.anti_piracy_enabled = anti_piracy_enabled
        self.anti_piracy_level = anti_piracy_level
        self.source_game_dir = source_game_dir
        self.steam_app_id = steam_app_id
        self.store_url = store_url
        self.widget_theme = widget_theme
        self.widget_show_price = widget_show_price
        self.widget_show_desc = widget_show_desc
        self.widget_flip_image = widget_flip_image
        self.do_backup = do_backup

    def run(self):
        temp_payload_path = "payload_temp.zstd"
        try:
            self.status_update.emit("กำลังเตรียมบีบอัดไฟล์ด้วยระบบ Zstandard...")
            
            # 1. รวบรวมไฟล์และโฟลเดอร์ที่จะแอดเข้าคลังเก็บข้อมูล
            files_to_pack = []
            for item in self.file_items:
                source_path = item["path"]
                if item["type"] == "ไฟล์":
                    files_to_pack.append((source_path, os.path.basename(source_path)))
                else:
                    parent_dir = os.path.dirname(source_path)
                    for root, dirs, files in os.walk(source_path):
                        for file in files:
                            full_file_path = os.path.join(root, file)
                            arcname = os.path.relpath(full_file_path, parent_dir).replace("\\", "/")
                            # ป้องกัน Path Traversal ตั้งแต่ขั้นตอนการแพ็ค
                            cleaned_parts = [p for p in arcname.split("/") if p and p != "."]
                            if any(p == ".." for p in cleaned_parts) or os.path.isabs(arcname):
                                raise ValueError(f"ตรวจพบโครงสร้างพาธที่ไม่ปลอดภัย: {arcname}")
                            arcname = "/".join(cleaned_parts)
                            files_to_pack.append((full_file_path, arcname))
            
            # 2. บีบอัดแต่ละไฟล์ด้วยความเร็วสูง (เปิดใช้งาน CPU ครบทุกคอร์/เธรด threads=-1)
            files_manifest = []
            payload_data = bytearray()
            total_files = len(files_to_pack)
            
            c = zstandard.ZstdCompressor(level=self.comp_level, threads=-1)
            
            for idx, (full_path, arcname) in enumerate(files_to_pack):
                self.status_update.emit(f"กำลังบีบอัดด้วย Zstd ({idx+1}/{total_files}): {arcname}")
                with open(full_path, "rb") as f:
                    file_bytes = f.read()
                
                compressed_bytes = c.compress(file_bytes)
                offset = len(payload_data)
                payload_data.extend(compressed_bytes)
                
                files_manifest.append({
                    "name": arcname,
                    "size": len(file_bytes),
                    "compressed_size": len(compressed_bytes),
                    "offset": offset
                })
            
            # 3. จัดทำสารบัญระบบไฟล์และตั้งค่าการติดตั้ง (Config + Manifest)
            clean_app_id = str(self.steam_app_id).strip()
            store_app_id = ""
            if self.store_url:
                m = re.search(r"/app/(\d+)", self.store_url)
                if m:
                    store_app_id = m.group(1)
            if not clean_app_id and store_app_id:
                clean_app_id = store_app_id

            header_image_url = ""
            header_image_b64 = ""
            is_free = False
            discount_percent = 0
            initial_price = ""
            final_price = ""
            game_desc = ""

            if self.anti_piracy_enabled and (clean_app_id or store_app_id):
                try:
                    self.status_update.emit("กำลังดาวน์โหลดรูปภาพ Steam Banner สำหรับระบบแจ้งเตือนลิขสิทธิ์...")

                    def _fetch_appdetails(aid):
                        if not aid:
                            return None
                        api_url = f"https://store.steampowered.com/api/appdetails?appids={aid}&cc=th&l=thai"
                        req = urllib.request.Request(api_url, headers={'User-Agent': 'Mozilla/5.0'})
                        with urllib.request.urlopen(req, timeout=4) as r:
                            api_res = json.loads(r.read().decode("utf-8"))
                        if api_res and aid in api_res and api_res[aid].get("success"):
                            return api_res[aid].get("data", {})
                        return None

                    def _download_img(url):
                        if not url or not str(url).startswith("https://"):
                            return ""
                        img_req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                        with urllib.request.urlopen(img_req, timeout=5) as img_r:
                            img_bytes = img_r.read()
                            if img_bytes and len(img_bytes) > 512:
                                return base64.b64encode(img_bytes).decode("ascii")
                        return ""

                    # 1. ดึงข้อมูลจาก App ID หลักของเกมก่อน
                    g_data = _fetch_appdetails(clean_app_id)
                    if g_data:
                        h_url = g_data.get("header_image")
                        b64 = _download_img(h_url)
                        if b64:
                            header_image_url = h_url
                            header_image_b64 = b64
                        p_info = g_data.get("price_overview", {})
                        is_free = g_data.get("is_free", False)
                        discount_percent = p_info.get("discount_percent", 0)
                        initial_price = p_info.get("initial_formatted", "")
                        final_price = p_info.get("final_formatted", "")
                        game_desc = g_data.get("short_description", "")
                    elif clean_app_id:
                        # Fallback สำหรับเกมที่ไม่มีหน้าร้านค้าเดี่ยว (เช่น Delisted / Bundle-only อย่าง 460870)
                        for cdn_url in (
                            f"https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/{clean_app_id}/header.jpg",
                            f"https://cdn.akamai.steamstatic.com/steam/apps/{clean_app_id}/header.jpg",
                        ):
                            try:
                                b64 = _download_img(cdn_url)
                                if b64:
                                    header_image_url = cdn_url
                                    header_image_b64 = b64
                                    break
                            except Exception:
                                pass

                    # 2. หาก Store URL ระบุ App ID อื่น (เช่น 438490 แพ็กเกจหลัก) ให้ดึงราคา/คำอธิบาย (และรูปสำรองหากยังไม่มี)
                    if store_app_id and store_app_id != clean_app_id and (not final_price and not is_free):
                        s_data = _fetch_appdetails(store_app_id)
                        if s_data:
                            p_info = s_data.get("price_overview", {})
                            is_free = s_data.get("is_free", False)
                            discount_percent = p_info.get("discount_percent", 0)
                            initial_price = p_info.get("initial_formatted", "")
                            final_price = p_info.get("final_formatted", "")
                            if not game_desc:
                                game_desc = s_data.get("short_description", "")
                            if not header_image_b64:
                                h_url = s_data.get("header_image")
                                b64 = _download_img(h_url)
                                if b64:
                                    header_image_url = h_url
                                    header_image_b64 = b64
                except Exception as ex:
                    self.status_update.emit(f"หมายเหตุ: ไม่สามารถดาวน์โหลดรูป Banner แบบออฟไลน์ได้ ({ex})")

            config = {
                "mod_name": self.mod_name,
                "steam_path_pattern": self.steam_pattern,
                "anti_piracy_enabled": self.anti_piracy_enabled,
                "anti_piracy_level": self.anti_piracy_level,
                "steam_app_id": clean_app_id,
                "store_url": self.store_url,
                "widget_theme": self.widget_theme,
                "widget_show_price": self.widget_show_price,
                "widget_show_desc": self.widget_show_desc,
                "widget_flip_image": self.widget_flip_image,
                "header_image_url": header_image_url,
                "header_image_b64": header_image_b64,
                "is_free": is_free,
                "discount_percent": discount_percent,
                "initial_price": initial_price,
                "final_price": final_price,
                "game_desc": game_desc,
                "do_backup": self.do_backup,
                "files": files_manifest
            }
            
            config_bytes = json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8")
            c_config = zstandard.ZstdCompressor(level=self.comp_level)
            compressed_config = c_config.compress(config_bytes)
            
            # 4. เข้ารหัสด้วยระบบ Dual-Chunk AES-256-GCM (Header + Body ตามระดับ DRM Level)
            self.status_update.emit("กำลังเข้ารหัสความปลอดภัย AES-256-GCM...")
            drm_level = (self.anti_piracy_level or "strict").lower() if self.anti_piracy_enabled else "disabled"
            if drm_level == "strict":
                game_context = crypto_engine.get_asset_bound_context(
                    game_dir=self.source_game_dir,
                    pattern=self.steam_pattern,
                    app_id=self.steam_app_id
                )
            elif drm_level in ("relaxed", "universal"):
                # Version-independent key binding (AppID + Pattern only, does not break on game patches)
                game_context = crypto_engine.get_asset_bound_context(
                    game_dir="",
                    pattern=self.steam_pattern,
                    app_id=self.steam_app_id
                )
            else:
                game_context = ""
                
            encrypted_header = crypto_engine.encrypt_payload(compressed_config, context="")
            encrypted_body = crypto_engine.encrypt_payload(payload_data, context=game_context)
            
            # 5. ประกอบเข้ากับ extractor.exe และใส่ลายเซ็น 32 ไบต์ท้ายไฟล์ (Dual-Chunk Obfuscated Trailer)
            self.status_update.emit(f"กำลังประกอบไฟล์เพื่อสร้างตัวติดตั้ง .exe ที่:\n{self.output_path}")
            out_dir = os.path.dirname(self.output_path)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            
            with open(self.output_path, "wb") as outfile:
                with open(self.extractor_stub_path, "rb") as infile_stub:
                    outfile.write(infile_stub.read())
                outfile.write(encrypted_header)
                outfile.write(encrypted_body)
                outfile.write(crypto_engine.encode_dual_trailer(len(encrypted_header), len(encrypted_body), title=self.mod_name))

            self.pack_complete.emit(True, "สำเร็จ: สร้างไฟล์ติดตั้งม็อดเสร็จสมบูรณ์!")
        except Exception as e:
            self.pack_complete.emit(False, str(e))
        finally:
            if os.path.exists(temp_payload_path):
                try:
                    os.remove(temp_payload_path)
                except Exception:
                    pass


class AntiPiracyWidget(QFrame):
    def __init__(self, steam_app_id="", store_url="", theme="steam", show_price=True, show_desc=True, flip_image=False, parent=None, is_preview=False):
        super().__init__(parent)
        self.steam_app_id = steam_app_id
        self.store_url = store_url
        self.theme = theme
        self.show_price = show_price
        self.show_desc = show_desc
        self.flip_image = flip_image
        self.is_preview = is_preview
        self.game_data = None
        self.header_pixmap = None
        
        self.setObjectName("antiPiracyWidget")
        self.setMinimumSize(480, 420)
        self.setup_ui()
        self.refresh_preview(steam_app_id, store_url, theme, show_price, show_desc, flip_image, force_fetch=True)

    def setup_ui(self):
        # ออกแบบโครงสร้างและ Widget หลัก
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(15, 15, 15, 15)
        self.layout.setSpacing(10)

        # 1. ข้อความเตือนความปลอดภัยด้านบน
        self.title_lbl = QLabel("⚠️ ตรวจพบระบบเกมที่ไม่ถูกต้อง (Piracy Detected)", self)
        self.title_lbl.setObjectName("warnTitle")
        self.layout.addWidget(self.title_lbl)

        self.desc_lbl = QLabel("ตัวติดตั้งม็อดสแกนพบไฟล์ดัดแปลง/Crack ในโฟลเดอร์เกมของท่าน\nโปรดสนับสนุนและช่วยเหลือผู้พัฒนาโดยการซื้อเกมลิขสิทธิ์แท้", self)
        self.desc_lbl.setObjectName("warnDesc")
        self.desc_lbl.setWordWrap(True)
        self.layout.addWidget(self.desc_lbl)

        # 2. การ์ดวิดเจ็ต Steam Store
        self.steam_card = QFrame(self)
        self.steam_card.setObjectName("steamCard")
        self.card_layout = QVBoxLayout(self.steam_card)
        self.card_layout.setContentsMargins(0, 0, 0, 0)
        self.card_layout.setSpacing(6)

        # รูปภาพ Banner ปกเกมด้านบน
        self.img_label = QLabel(self.steam_card)
        self.img_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.card_layout.addWidget(self.img_label)

        # ข้อมูลรายละเอียดของเกม
        self.info_widget = QWidget(self.steam_card)
        self.info_layout = QHBoxLayout(self.info_widget)
        self.info_layout.setContentsMargins(12, 4, 12, 8)
        self.info_layout.setSpacing(8)

        # ฝั่งซ้าย: ชื่อและคำอธิบาย
        self.text_layout = QVBoxLayout()
        self.text_layout.setSpacing(3)
        
        self.name_label = QLabel(self.info_widget)
        self.name_label.setObjectName("gameName")
        self.text_layout.addWidget(self.name_label)
        
        self.game_desc_lbl = QLabel(self.info_widget)
        self.game_desc_lbl.setObjectName("gameDesc")
        self.game_desc_lbl.setWordWrap(True)
        self.text_layout.addWidget(self.game_desc_lbl)
        
        self.info_layout.addLayout(self.text_layout, stretch=1)

        # ฝั่งขวา: ป้ายราคา Steam
        self.price_layout = QHBoxLayout()
        self.price_layout.setSpacing(4)
        self.price_layout.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.info_layout.addLayout(self.price_layout)

        self.card_layout.addWidget(self.info_widget)
        self.layout.addWidget(self.steam_card)

        # 3. ปุ่มการทำงานด้านล่างสุด
        self.btn_layout = QHBoxLayout()
        self.btn_layout.setSpacing(8)

        self.close_btn = QPushButton("ปิด", self)
        self.close_btn.clicked.connect(self.close_clicked)
        self.btn_layout.addWidget(self.close_btn)

        self.store_btn = QPushButton("เปิดหน้าร้านค้า Steam เพื่อซื้อเกมแท้", self)
        self.store_btn.setObjectName("storeBtn")
        self.store_btn.clicked.connect(self.open_store)
        self.btn_layout.addWidget(self.store_btn)

        self.layout.addLayout(self.btn_layout)

    def close_clicked(self):
        parent = self.parent()
        while parent:
            if isinstance(parent, QDialog):
                parent.reject()
                break
            parent = parent.parent()

    def open_store(self):
        url = ""
        if self.store_url:
            raw_url = str(self.store_url).strip()
            import re
            from urllib.parse import urlparse
            m = re.search(r"/app/(\d+)", raw_url)
            if m:
                url = f"steam://store/{m.group(1)}"
            else:
                parsed = urlparse(raw_url)
                if parsed.scheme == "https" and parsed.netloc.lower() in ("store.steampowered.com", "steamcommunity.com"):
                    url = raw_url
                elif parsed.scheme == "steam":
                    url = raw_url
                else:
                    return
        elif self.steam_app_id and str(self.steam_app_id).strip().isdigit():
            url = f"steam://store/{str(self.steam_app_id).strip()}"
        else:
            return
            
        if url:
            QDesktopServices.openUrl(QUrl(url))
        
        parent = self.parent()
        while parent:
            if isinstance(parent, QDialog):
                parent.accept()
                break
            parent = parent.parent()

    def refresh_preview(self, steam_app_id, store_url, theme, show_price, show_desc, flip_image, force_fetch=False):
        old_app_id = self.steam_app_id
        old_store_url = self.store_url
        self.steam_app_id = steam_app_id
        self.store_url = store_url
        self.theme = theme
        self.show_price = show_price
        self.show_desc = show_desc
        self.flip_image = flip_image

        self.close_btn.setVisible(not self.is_preview)

        # 1. โหลดข้อมูลรายละเอียดเกมจาก Steam (เฉพาะเวลาเปลี่ยน App ID / Store URL หรือบังคับโหลด)
        store_app_id = ""
        if self.store_url:
            m = re.search(r"/app/(\d+)", str(self.store_url))
            if m:
                store_app_id = m.group(1)

        if (self.steam_app_id or store_app_id) and (force_fetch or self.steam_app_id != old_app_id or self.store_url != old_store_url or not self.game_data):
            self.game_data = None
            self.header_pixmap = None
            try:
                import urllib.request
                import json

                def _fetch_api(aid):
                    if not aid:
                        return None
                    url = f"https://store.steampowered.com/api/appdetails?appids={aid}&cc=th&l=thai"
                    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                    with urllib.request.urlopen(req, timeout=2.5) as r:
                        res = json.loads(r.read().decode("utf-8"))
                    if res and str(aid) in res and res[str(aid)].get("success"):
                        return res[str(aid)]["data"]
                    return None

                def _load_pix(img_url):
                    if not img_url or not str(img_url).startswith("https://"):
                        return None
                    img_req = urllib.request.Request(img_url, headers={'User-Agent': 'Mozilla/5.0'})
                    with urllib.request.urlopen(img_req, timeout=2.5) as img_res:
                        img_bytes = img_res.read()
                    if img_bytes and len(img_bytes) > 512:
                        qimg = QImage.fromData(img_bytes)
                        if not qimg.isNull():
                            return QPixmap.fromImage(qimg)
                    return None

                primary_id = str(self.steam_app_id).strip()
                g_data = _fetch_api(primary_id)
                if g_data:
                    self.game_data = g_data
                    self.header_pixmap = _load_pix(g_data.get("header_image"))
                elif primary_id:
                    # Fallback รูปปกจาก Steam CDN โดยตรงสำหรับเกมไม่มีหน้าร้านค้าเดี่ยว
                    for cdn_url in (
                        f"https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/{primary_id}/header.jpg",
                        f"https://cdn.akamai.steamstatic.com/steam/apps/{primary_id}/header.jpg",
                    ):
                        try:
                            pix = _load_pix(cdn_url)
                            if pix:
                                self.header_pixmap = pix
                                break
                        except Exception:
                            pass

                # หากมี Store URL ชี้ไป App ID อื่น (เช่นแพ็กเกจหลัก) ให้ดึงราคา/คำอธิบายมาแสดงด้วย
                if store_app_id and store_app_id != primary_id and not self.game_data:
                    s_data = _fetch_api(store_app_id)
                    if s_data:
                        self.game_data = s_data
                        if not self.header_pixmap:
                            self.header_pixmap = _load_pix(s_data.get("header_image"))
            except Exception:
                pass

        # 2. ปรับแต่งสไตล์ตามธีมที่ระบุ
        if self.theme == "cyberpunk":
            dialog_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #120205, stop:1 #050001)"
            dialog_border = "1px solid #f43f5e"
            card_bg = "#1f050b"
            card_border = "1px solid #e11d48"
            title_color = "#f43f5e"
            desc_color = "#94a3b8"
            game_name_color = "#f43f5e"
            game_desc_color = "#fda4af"
            price_bg = "#120205"
            price_color = "#ffffff"
            discount_bg = "#e11d48"
            discount_color = "#ffffff"
            btn_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #e11d48, stop:1 #9f1239)"
            btn_hover = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #f43f5e, stop:1 #be123c)"
        elif self.theme == "midnight":
            dialog_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #090d16, stop:1 #030508)"
            dialog_border = "1px solid #334155"
            card_bg = "#1e293b"
            card_border = "1px solid #475569"
            title_color = "#ef4444"
            desc_color = "#64748b"
            game_name_color = "#38bdf8"
            game_desc_color = "#94a3b8"
            price_bg = "#0f172a"
            price_color = "#ffffff"
            discount_bg = "#0284c7"
            discount_color = "#ffffff"
            btn_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0284c7, stop:1 #0369a1)"
            btn_hover = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #38bdf8, stop:1 #0284c7)"
        else:  # steam
            dialog_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1a1515, stop:1 #0f0a0a)"
            dialog_border = "1px solid #ef4444"
            card_bg = "#171d25"
            card_border = "1px solid #2a475e"
            title_color = "#ef4444"
            desc_color = "#94a3b8"
            game_name_color = "#ffffff"
            game_desc_color = "#acb2b8"
            price_bg = "#000000"
            price_color = "#ffffff"
            discount_bg = "#4c6b22"
            discount_color = "#a3d200"
            btn_bg = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #a3d200, stop:1 #7a9c00)"
            btn_hover = "qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #b5e800, stop:1 #8eb500)"

        self.setStyleSheet(f"""
            QFrame#antiPiracyWidget {{
                background: {dialog_bg};
                border: {dialog_border};
                border-radius: 8px;
            }}
            QLabel {{
                color: #f8fafc;
                font-family: 'Segoe UI', system-ui, sans-serif;
            }}
            QLabel#warnTitle {{
                color: {title_color};
                font-size: 15px;
                font-weight: bold;
                background: transparent;
                border: none;
            }}
            QLabel#warnDesc {{
                color: {desc_color};
                font-size: 11px;
                background: transparent;
                border: none;
            }}
            
            /* การแต่งการ์ด Steam Widget */
            QFrame#steamCard {{
                background-color: {card_bg};
                border: {card_border};
                border-radius: 6px;
            }}
            QLabel#gameName {{
                color: {game_name_color};
                font-size: 13px;
                font-weight: bold;
                background: transparent;
                border: none;
            }}
            QLabel#gameDesc {{
                color: {game_desc_color};
                font-size: 10px;
                background: transparent;
                border: none;
            }}
            
            QPushButton {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1e293b, stop:1 #0f172a);
                color: #f8fafc;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 6px 12px;
                font-weight: bold;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1e293b, stop:1 #334155);
                border-color: #475569;
            }}
            QPushButton#storeBtn {{
                background: {btn_bg};
                color: #ffffff;
                border: none;
                font-weight: bold;
            }}
            QPushButton#storeBtn:hover {{
                background: {btn_hover};
            }}
        """)

        # 3. อัปเดตรูปภาพแบนเนอร์ (อัตราส่วน Steam 92:43 หรือ 2.14:1)
        if self.header_pixmap:
            pix = self.header_pixmap
            if self.flip_image:
                pix = pix.transformed(QTransform().scale(-1, 1))
            self.img_label.setPixmap(pix.scaled(460, 215, Qt.AspectRatioMode.KeepAspectRatioByExpanding, Qt.TransformationMode.SmoothTransformation))
        else:
            placeholder = QPixmap(460, 215)
            placeholder.fill(QColor("#1b2838"))
            self.img_label.setPixmap(placeholder)

        # 4. อัปเดตข้อความ รายละเอียด
        game_name_str = "หน้าร้านค้าของเกมนี้บน Steam"
        game_desc_str = "ซื้อเกมแท้เพื่อความปลอดภัย อัปเดตแพตช์สะดวก และสนับสนุนนักพัฒนาเกม"
        
        if self.game_data:
            game_name_str = self.game_data.get("name", game_name_str)
            game_desc_str = self.game_data.get("short_description", game_desc_str)
            if len(game_desc_str) > 80:
                game_desc_str = game_desc_str[:77] + "..."

        self.name_label.setText(game_name_str)
        self.game_desc_lbl.setText(game_desc_str)
        self.game_desc_lbl.setVisible(self.show_desc)

        # 5. อัปเดตป้ายราคา (ระบบขีดฆ่าสีเขียวเหลืองสไตล์ Steam)
        while self.price_layout.count():
            item = self.price_layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

        if self.show_price:
            if self.game_data:
                price_info = self.game_data.get("price_overview")
                is_free = self.game_data.get("is_free")
                
                if is_free:
                    price_lbl = QLabel("เล่นฟรี (Free)", self.info_widget)
                    price_lbl.setStyleSheet(f"color: {price_color}; background-color: {price_bg}; border-radius: 3px; padding: 4px 8px; font-size: 11px; font-weight: bold; border: none;")
                    self.price_layout.addWidget(price_lbl)
                elif price_info:
                    disc_pct = price_info.get("discount_percent", 0)
                    final_price = price_info.get("final_formatted", "")
                    initial_price = price_info.get("initial_formatted", "")
                    
                    if disc_pct > 0:
                        # สร้างราคาสองแถวสไตล์ Steam
                        price_container = QFrame(self.info_widget)
                        price_container.setStyleSheet("background: transparent; border: none;")
                        container_layout = QHBoxLayout(price_container)
                        container_layout.setContentsMargins(0, 0, 0, 0)
                        container_layout.setSpacing(0)
                        
                        # ป้ายเปอร์เซ็นต์ลดราคา (ฝั่งซ้าย)
                        disc_lbl = QLabel(f"-{disc_pct}%", price_container)
                        disc_lbl.setStyleSheet("""
                            background-color: #4c6b22; 
                            color: #a3d200; 
                            font-size: 12px; 
                            font-weight: bold; 
                            padding: 3px 5px; 
                            border-top-left-radius: 3px; 
                            border-bottom-left-radius: 3px;
                            border: none;
                        """)
                        container_layout.addWidget(disc_lbl)
                        
                        # กล่องใส่ราคาสองแถว (ฝั่งขวา)
                        price_box = QFrame(price_container)
                        price_box.setStyleSheet(f"background-color: #1a2734; border-top-right-radius: 3px; border-bottom-right-radius: 3px; border: none;")
                        box_layout = QVBoxLayout(price_box)
                        box_layout.setContentsMargins(6, 1, 6, 1)
                        box_layout.setSpacing(0)
                        
                        # ราคาเต็ม (ขีดฆ่า)
                        old_price_lbl = QLabel(f"<s>{initial_price}</s>", price_box)
                        old_price_lbl.setStyleSheet("color: #707070; font-size: 8px; border: none;")
                        old_price_lbl.setTextFormat(Qt.TextFormat.RichText)
                        box_layout.addWidget(old_price_lbl)
                        
                        # ราคาลดแล้ว (สีเขียวเหลือง)
                        new_price_lbl = QLabel(final_price, price_box)
                        new_price_lbl.setStyleSheet("color: #a3d200; font-weight: bold; font-size: 10px; border: none;")
                        box_layout.addWidget(new_price_lbl)
                        
                        container_layout.addWidget(price_box)
                        self.price_layout.addWidget(price_container)
                    else:
                        price_lbl = QLabel(final_price, self.info_widget)
                        price_lbl.setStyleSheet(f"color: {price_color}; background-color: {price_bg}; border-radius: 3px; padding: 4px 8px; font-size: 11px; font-weight: bold; border: none;")
                        self.price_layout.addWidget(price_lbl)
                else:
                    price_lbl = QLabel("เปิดบน Steam", self.info_widget)
                    price_lbl.setStyleSheet(f"color: {price_color}; background-color: {price_bg}; border-radius: 3px; padding: 4px 8px; font-size: 11px; font-weight: bold; border: none;")
                    self.price_layout.addWidget(price_lbl)
            else:
                price_lbl = QLabel("฿379.00", self.info_widget)
                price_lbl.setStyleSheet(f"color: {price_color}; background-color: {price_bg}; border-radius: 3px; padding: 4px 8px; font-size: 11px; font-weight: bold; border: none;")
                self.price_layout.addWidget(price_lbl)


class PackerWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowType.WindowMaximizeButtonHint)
        self.file_items = []  # ข้อมูลไฟล์: {"path", "name", "type", "size", "bytes"}
        if getattr(sys, 'frozen', False):
            base_app_dir = os.path.dirname(os.path.abspath(sys.executable))
        else:
            base_app_dir = os.path.dirname(os.path.abspath(__file__))

        local_stub = os.path.normpath(os.path.join(base_app_dir, "bin", "extractor.exe"))
        if os.path.exists(local_stub):
            self.extractor_stub_path = local_stub
        elif getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
            self.extractor_stub_path = os.path.normpath(os.path.join(sys._MEIPASS, "bin", "extractor.exe"))
        else:
            self.extractor_stub_path = local_stub
        self.compile_worker = None
        self.pack_worker = None

        self.preview_timer = QTimer(self)
        self.preview_timer.setSingleShot(True)
        self.preview_timer.timeout.connect(self.trigger_preview_fetch)

        self.init_ui()
        self.check_stub_status()
        self.load_presets()
        self.set_clean_defaults()
        self.setup_preview_signals()
        self.apply_dark_title_bar()

    def apply_dark_title_bar(self):
        if sys.platform != "win32":
            return
        try:
            import ctypes
            hwnd = int(self.winId())
            dwmapi = ctypes.WinDLL("dwmapi")
            
            # 1. เปิดใช้ Immersive Dark Mode เพื่อให้ขอบและสีพื้นฐานเป็นสีเข้ม
            use_dark_mode = ctypes.c_int(1)
            # พยายามใช้ DWMWA_USE_IMMERSIVE_DARK_MODE (ค่า 20 สำหรับ Win11 / Win10 เวอร์ชันใหม่)
            hr = dwmapi.DwmSetWindowAttribute(
                hwnd,
                20,
                ctypes.byref(use_dark_mode),
                ctypes.sizeof(use_dark_mode)
            )
            if hr != 0:
                # พยายามใช้ค่า 19 (สำหรับ Win10 เวอร์ชันเก่า)
                dwmapi.DwmSetWindowAttribute(
                    hwnd,
                    19,
                    ctypes.byref(use_dark_mode),
                    ctypes.sizeof(use_dark_mode)
                )
                
            # 2. ปรับสีแถบหัวหน้าต่าง (Caption Color) ให้ตรงกับโทนสีหลักของโปรแกรม (#0f172a / slate-900)
            # COLORREF ใน Windows คือ 0x00BBGGRR -> #0f172a (R=15, G=23, B=42) -> 0x002A170F
            caption_color = ctypes.c_int(0x002A170F)
            dwmapi.DwmSetWindowAttribute(
                hwnd,
                35, # DWMWA_CAPTION_COLOR
                ctypes.byref(caption_color),
                ctypes.sizeof(caption_color)
            )
            
            # 3. ปรับสีตัวอักษรของหัวหน้าต่างให้เป็นสีขาว/สว่าง (#f8fafc -> R=248, G=250, B=252) -> 0x00FCFAFA
            text_color = ctypes.c_int(0x00FCFAFA)
            dwmapi.DwmSetWindowAttribute(
                hwnd,
                36, # DWMWA_TEXT_COLOR
                ctypes.byref(text_color),
                ctypes.sizeof(text_color)
            )
        except Exception as e:
            print(f"Failed to apply dark title bar: {e}")

    def init_ui(self):
        self.setWindowTitle("โปรแกรมสร้างตัวติดตั้งม็อด Steam v1.0")
        self.setFixedSize(1380, 680)  # ขยายความยาวแนวนอนและขยายความสูงเล็กน้อยเพื่อจัดวางแนวนอนได้อย่างสวยงาม

        # Central Widget & การตกแต่ง
        central_widget = QWidget(self)
        central_widget.setObjectName("centralWidget")
        self.setCentralWidget(central_widget)

        self.setStyleSheet("""
            QWidget#centralWidget {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1e293b, stop:1 #0f172a);
            }
            QLabel {
                color: #e2e8f0;
                font-family: 'Segoe UI', system-ui, sans-serif;
                font-size: 12px;
                font-weight: bold;
            }
            QLabel#mainTitle {
                color: #38bdf8;
                font-size: 20px;
                font-weight: bold;
                margin-bottom: 2px;
            }
            QLineEdit, QComboBox {
                background-color: #1e293b;
                color: #f8fafc;
                border: 1px solid #475569;
                border-radius: 6px;
                padding: 5px;
                font-size: 12px;
            }
            QLineEdit:focus, QComboBox:focus {
                border-color: #38bdf8;
            }
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0f172a, stop:1 #1e293b);
                color: #f8fafc;
                border: 1px solid #475569;
                border-radius: 6px;
                padding: 6px 12px;
                font-weight: bold;
                font-size: 11px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1e293b, stop:1 #334155);
                border-color: #64748b;
            }
            QPushButton#buildButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #0369a1);
                color: #ffffff;
                border: none;
                border-radius: 6px;
                padding: 10px 20px;
                font-size: 13px;
                font-weight: bold;
            }
            QPushButton#buildButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #38bdf8, stop:1 #0284c7);
            }
            QPushButton#buildButton:disabled {
                background: #334155;
                color: #64748b;
            }
            QCheckBox {
                color: #e2e8f0;
                font-size: 11px;
                font-weight: bold;
            }
        """)

        # เลย์เอาท์หลักแนวระนาบ
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(15, 12, 15, 12)
        main_layout.setSpacing(10)

        # หัวข้อโปรแกรม
        title_label = QLabel("ระบบสร้างตัวติดตั้งม็อดสำหรับเกม Steam", self)
        title_label.setObjectName("mainTitle")
        main_layout.addWidget(title_label)

        # ตัวแบ่งหน้าจอซ้าย-ขวา
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # ----------------------------------------------------
        # ฝั่งซ้าย (~50%): Mod Settings & Files (เรียงแบบแนวนอน)
        # ----------------------------------------------------
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 8, 0)
        left_layout.setSpacing(8)

        # จัดเลย์เอาท์ Mod Settings เป็นแบบ Grid 2 คอลัมน์ เพื่อประหยัดพื้นที่แนวตั้ง
        settings_grid = QGridLayout()
        settings_grid.setSpacing(6)

        settings_grid.addWidget(QLabel("ชื่อม็อด (ชื่อที่จะแสดงให้ผู้เล่นเห็น):"), 0, 0)
        self.mod_name_input = QComboBox(self)
        self.mod_name_input.setEditable(True)
        self.mod_name_input.lineEdit().setPlaceholderText("เช่น ม็อดภาษาไทย, ม็อดความละเอียดสูง")
        settings_grid.addWidget(self.mod_name_input, 1, 0)

        settings_grid.addWidget(QLabel("โครงสร้างเส้นทางปลายทางของเกมใน Steam:"), 0, 1)
        self.steam_pattern_input = QLineEdit(self)
        self.steam_pattern_input.setText("SteamLibrary\\steamapps\\common\\")
        self.steam_pattern_input.setPlaceholderText("เช่น SteamLibrary\\steamapps\\common\\ชื่อโฟลเดอร์เกม")
        settings_grid.addWidget(self.steam_pattern_input, 1, 1)

        settings_grid.addWidget(QLabel("ตำแหน่งที่ต้องการเซฟไฟล์ติดตั้ง (.exe):"), 2, 0)
        out_path_layout = QHBoxLayout()
        out_path_layout.setSpacing(5)
        self.out_exe_input = QLineEdit(self)
        self.out_exe_input.setPlaceholderText("เลือกตำแหน่งเพื่อเซฟไฟล์ติดตั้ง .exe")
        self.out_browse_btn = QPushButton("เลือกตำแหน่ง...", self)
        self.out_browse_btn.clicked.connect(self.browse_output_exe)
        out_path_layout.addWidget(self.out_exe_input)
        out_path_layout.addWidget(self.out_browse_btn)
        settings_grid.addLayout(out_path_layout, 3, 0)

        settings_grid.addWidget(QLabel("ระดับความแรงการบีบอัดไฟล์ (Compression Level):"), 2, 1)
        self.comp_level_combo = QComboBox(self)
        self.comp_level_combo.addItem("เน้นเร็วที่สุด (Zstandard Level 3 - บีบอัดเร็วมาก)")
        self.comp_level_combo.addItem("สมดุล/ทั่วไป (Zstandard Level 12 - ขนาดเล็กมาก)")
        self.comp_level_combo.addItem("บีบอัดขั้นสุด (Zstandard Level 19 - ขนาดเล็กที่สุด)")
        self.comp_level_combo.setCurrentIndex(1)
        settings_grid.addWidget(self.comp_level_combo, 3, 1)

        settings_grid.addWidget(QLabel("โฟลเดอร์เกมต้นฉบับบนเครื่อง (สำหรับผูกกุญแจความปลอดภัย):"), 4, 0, 1, 2)
        source_dir_layout = QHBoxLayout()
        source_dir_layout.setSpacing(5)
        self.source_dir_input = QLineEdit(self)
        self.source_dir_input.setPlaceholderText("ระบุโฟลเดอร์ติดตั้งเกมบนเครื่องของคุณ หรือปล่อยว่างเพื่อตรวจหาอัตโนมัติ...")
        self.source_dir_browse_btn = QPushButton("เลือกโฟลเดอร์เกม...", self)
        self.source_dir_browse_btn.clicked.connect(self.browse_source_game_dir)
        source_dir_layout.addWidget(self.source_dir_input)
        source_dir_layout.addWidget(self.source_dir_browse_btn)
        settings_grid.addLayout(source_dir_layout, 5, 0, 1, 2)

        left_layout.addLayout(settings_grid)

        # รายการไฟล์และโฟลเดอร์ที่จะแตก (วาง DropZone และตารางคู่กันแนวขวาง)
        left_layout.addWidget(QLabel("ไฟล์และโฟลเดอร์ที่จะบรรจุลงในม็อด:"))
        
        files_hbox = QHBoxLayout()
        files_hbox.setSpacing(10)

        self.drop_zone = DropZone(self)
        self.drop_zone.files_dropped.connect(self.add_dropped_files)
        self.drop_zone.clicked.connect(self.browse_add_files)
        self.drop_zone.setFixedWidth(200)  # บีบขนาดความกว้าง DropZone ให้กะทัดรัด
        files_hbox.addWidget(self.drop_zone)

        # ตารางแสดงรายการไฟล์
        self.table_widget = QTableWidget(self)
        self.table_widget.setColumnCount(4)
        self.table_widget.setHorizontalHeaderLabels(["ชื่อไฟล์/โฟลเดอร์", "ประเภท", "ตำแหน่งต้นทาง", "ขนาด"])
        self.table_widget.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_widget.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_widget.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table_widget.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_widget.setStyleSheet("""
            QTableWidget {
                background-color: #1e293b;
                gridline-color: #334155;
                color: #f8fafc;
                border: 1px solid #475569;
                border-radius: 6px;
            }
            QHeaderView::section {
                background-color: #0f172a;
                color: #f8fafc;
                padding: 4px;
                border: 1px solid #334155;
                font-weight: bold;
            }
        """)
        files_hbox.addWidget(self.table_widget, stretch=1)
        left_layout.addLayout(files_hbox, stretch=1)

        # ปุ่มจัดการตาราง
        tbl_actions = QHBoxLayout()
        tbl_actions.setSpacing(10)
        self.clear_btn = QPushButton("ลบทั้งหมด", self)
        self.clear_btn.clicked.connect(self.clear_file_list)
        self.remove_btn = QPushButton("ลบรายการที่เลือก", self)
        self.remove_btn.clicked.connect(self.remove_selected_file)
        tbl_actions.addWidget(self.clear_btn)
        tbl_actions.addWidget(self.remove_btn)
        tbl_actions.addStretch()
        left_layout.addLayout(tbl_actions)

        splitter.addWidget(left_panel)

        # ----------------------------------------------------
        # ฝั่งขวา (~50%): Anti-Piracy Settings & Live Preview
        # ----------------------------------------------------
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(8, 0, 0, 0)
        right_layout.setSpacing(8)

        # จัดกลุ่มควบคุม Anti-Piracy และพรีวิวเคียงข้างกันในแนวนอน
        ap_preview_hbox = QHBoxLayout()
        ap_preview_hbox.setSpacing(10)

        # กล่องตั้งค่าการป้องกันเกมเถื่อน
        anti_piracy_group = QFrame(self)
        anti_piracy_group.setObjectName("antiPiracyGroup")
        anti_piracy_group.setStyleSheet("QFrame#antiPiracyGroup { background-color: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 8px; }")
        anti_piracy_group.setFixedWidth(280)  # ปรับลดหน้ากว้างกล่องควบคุมลง
        ap_layout = QVBoxLayout(anti_piracy_group)
        ap_layout.setSpacing(6)

        self.anti_piracy_checkbox = QCheckBox("เปิดใช้งานระบบตรวจสอบลิขสิทธิ์", self)
        self.anti_piracy_checkbox.setChecked(True)
        self.anti_piracy_checkbox.toggled.connect(self.toggle_anti_piracy_inputs)
        ap_layout.addWidget(self.anti_piracy_checkbox)

        self.drm_level_label = QLabel("ระดับความเข้มงวด (DRM Level):", self)
        ap_layout.addWidget(self.drm_level_label)
        self.drm_level_combo = QComboBox(self)
        self.drm_level_combo.addItem("🍃 มาตรฐาน/ผ่อนปรน (Relaxed - แนะนำ รองรับอัปเดตเกม)", "relaxed")
        self.drm_level_combo.addItem("🛡️ เข้มงวด (Strict - ล็อกเวอร์ชันไฟล์ .exe เป๊ะ)", "strict")
        self.drm_level_combo.addItem("🌐 สากล (Universal - Steam, Epic, GOG)", "universal")
        self.drm_level_combo.addItem("⚪ ปิดระบบความปลอดภัย (Disabled)", "disabled")
        self.drm_level_combo.currentIndexChanged.connect(self.on_drm_level_changed)
        ap_layout.addWidget(self.drm_level_combo)

        self.steam_app_id_label = QLabel("รหัสเกม (Steam App ID):", self)
        ap_layout.addWidget(self.steam_app_id_label)
        self.steam_app_id_input = QLineEdit(self)
        self.steam_app_id_input.setPlaceholderText("ระบุรหัสตัวเลข App ID...")
        ap_layout.addWidget(self.steam_app_id_input)

        self.store_url_label = QLabel("ลิงก์หน้าร้านค้าของแท้:", self)
        ap_layout.addWidget(self.store_url_label)
        self.store_url_input = QLineEdit(self)
        self.store_url_input.setPlaceholderText("เช่น Steam Link...")
        ap_layout.addWidget(self.store_url_input)

        # ปรับแต่ง Widget
        self.widget_opts_label = QLabel("การปรับแต่ง Steam Store Widget:", self)
        ap_layout.addWidget(self.widget_opts_label)
        
        self.widget_theme_combo = QComboBox(self)
        self.widget_theme_combo.addItem("ธีมร้านค้า Steam (Steam Blue)")
        self.widget_theme_combo.addItem("ธีมไซเบอร์พังก์ (Cyberpunk Red)")
        self.widget_theme_combo.addItem("ธีมมืดเรียบหรู (Midnight Dark)")
        ap_layout.addWidget(self.widget_theme_combo)

        self.widget_show_price_chk = QCheckBox("แสดงราคาของเกมบนวิดเจ็ต", self)
        self.widget_show_price_chk.setChecked(True)
        ap_layout.addWidget(self.widget_show_price_chk)

        self.widget_show_desc_chk = QCheckBox("แสดงคำอธิบายเกมสั้น", self)
        self.widget_show_desc_chk.setChecked(True)
        ap_layout.addWidget(self.widget_show_desc_chk)

        self.widget_flip_image_chk = QCheckBox("กลับรูปภาพแบนเนอร์แนวนอน", self)
        self.widget_flip_image_chk.setChecked(False)
        ap_layout.addWidget(self.widget_flip_image_chk)

        ap_preview_hbox.addWidget(anti_piracy_group)

        # ฝั่งขวาของกล่อง: ฝังหน้าต่างเตือน Widget ตัวอย่างสด (Live Preview)
        # ปรับขนาดหน้าต่างพรีวิวเป็น 480x380 เพื่อให้สอดรับกับความกว้างแบบแนวนอนได้อย่างลงตัว
        self.preview_widget = AntiPiracyWidget(parent=self, is_preview=True)
        self.preview_widget.setFixedSize(480, 380)
        ap_preview_hbox.addWidget(self.preview_widget)

        right_layout.addLayout(ap_preview_hbox)

        # บันทึกการทำงานและสถานะตัวติดตั้งหลัก
        right_layout.addWidget(QLabel("บันทึกการทำงานของการสร้างไฟล์ติดตั้ง:"))
        self.log_console = QTextEdit(self)
        self.log_console.setReadOnly(True)
        self.log_console.setFixedHeight(75)  # ลดความสูงลงเพื่อประหยัดพื้นที่
        self.log_console.setStyleSheet("background-color: #0f172a; border: 1px solid #334155; color: #38bdf8; font-family: Consolas, monospace;")
        right_layout.addWidget(self.log_console)

        # แสดงสถานะไฟล์ติดตั้งหลัก (Stub)
        self.stub_status_label = QLabel("สถานะตัวติดตั้งหลัก: กำลังตรวจสอบ...", self)
        self.stub_status_label.setStyleSheet("color: #e2e8f0; font-weight: bold; font-size: 11px;")
        right_layout.addWidget(self.stub_status_label)

        self.compile_stub_btn = QPushButton("คอมไพล์ตัวติดตั้งหลัก (.exe)", self)
        self.compile_stub_btn.clicked.connect(self.compile_extractor_stub)
        self.compile_stub_btn.setVisible(False)
        right_layout.addWidget(self.compile_stub_btn)

        splitter.addWidget(right_panel)
        main_layout.addWidget(splitter, stretch=1)
        
        # ตั้งค่าขนาดสัดส่วนการแบ่งหน้าจอเริ่มต้นของ Splitter เพื่อกระจายความกว้างแนวนอน
        splitter.setSizes([580, 770])

        # แถบแสดงขนาดข้อมูลและปุ่มบิลด์ด้านล่างสุด
        bottom_layout = QHBoxLayout()
        bottom_layout.setSpacing(10)
        self.total_size_label = QLabel("ขนาดรวม: 0 ไบต์", self)
        self.total_size_label.setStyleSheet("font-size: 13px; font-weight: bold; color: #cbd5e1;")
        bottom_layout.addWidget(self.total_size_label)
        bottom_layout.addStretch()

        self.build_btn = QPushButton("สร้างไฟล์ติดตั้งม็อด (.exe)", self)
        self.build_btn.setObjectName("buildButton")
        self.build_btn.clicked.connect(self.build_installer)
        bottom_layout.addWidget(self.build_btn)
        
        main_layout.addLayout(bottom_layout)



    def setup_preview_signals(self):
        self.steam_app_id_input.textChanged.connect(lambda: self.preview_timer.start(500))
        self.store_url_input.textChanged.connect(self.update_preview_visuals)
        self.widget_theme_combo.currentIndexChanged.connect(self.update_preview_visuals)
        self.widget_show_price_chk.toggled.connect(self.update_preview_visuals)
        self.widget_show_desc_chk.toggled.connect(self.update_preview_visuals)
        self.widget_flip_image_chk.toggled.connect(self.update_preview_visuals)
        self.mod_name_input.currentIndexChanged.connect(self.on_preset_selected)

    def trigger_preview_fetch(self):
        self.update_preview_visuals(force_fetch=True)

    def update_preview_visuals(self, force_fetch=False):
        app_id = self.steam_app_id_input.text().strip()
        store_url = self.store_url_input.text().strip()
        
        theme_idx = self.widget_theme_combo.currentIndex()
        if theme_idx == 0:
            theme = "steam"
        elif theme_idx == 1:
            theme = "cyberpunk"
        else:
            theme = "midnight"

        show_price = self.widget_show_price_chk.isChecked()
        show_desc = self.widget_show_desc_chk.isChecked()
        flip_image = self.widget_flip_image_chk.isChecked()

        self.preview_widget.refresh_preview(
            steam_app_id=app_id,
            store_url=store_url,
            theme=theme,
            show_price=show_price,
            show_desc=show_desc,
            flip_image=flip_image,
            force_fetch=force_fetch
        )

    def log(self, text):
        self.log_console.append(text)
        self.log_console.ensureCursorVisible()

    def check_stub_status(self):
        if os.path.exists(self.extractor_stub_path):
            self.stub_status_label.setText("สถานะตัวติดตั้งหลัก: พร้อมใช้งาน (พบ extractor.exe)")
            self.stub_status_label.setStyleSheet("color: #00e676; font-weight: bold;")
            self.compile_stub_btn.setVisible(False)
            self.build_btn.setEnabled(True)
        else:
            self.stub_status_label.setText("สถานะตัวติดตั้งหลัก: ⚠️ ไม่พบ extractor.exe")
            self.stub_status_label.setStyleSheet("color: #ff5252; font-weight: bold;")
            self.compile_stub_btn.setVisible(True)
            self.build_btn.setEnabled(False)

    def set_clean_defaults(self):
        self.mod_name_input.setCurrentText("")
        self.steam_pattern_input.setText("SteamLibrary\\steamapps\\common\\")
        self.out_exe_input.setText("")
        self.comp_level_combo.setCurrentIndex(1)  # ค่าเริ่มต้นสมดุล (Zstandard Level 12)
        self.source_dir_input.setText("")
        self.anti_piracy_checkbox.setChecked(True)
        self.drm_level_combo.setCurrentIndex(0)  # ค่าเริ่มต้น Strict
        self.steam_app_id_input.setText("")
        self.store_url_input.setText("")
        self.widget_theme_combo.setCurrentIndex(0)
        self.widget_show_price_chk.setChecked(True)
        self.widget_show_desc_chk.setChecked(True)
        self.widget_flip_image_chk.setChecked(False)
        self.toggle_anti_piracy_inputs(True)

    def on_drm_level_changed(self, idx):
        level_data = self.drm_level_combo.currentData()
        if level_data == "disabled":
            self.anti_piracy_checkbox.blockSignals(True)
            self.anti_piracy_checkbox.setChecked(False)
            self.anti_piracy_checkbox.blockSignals(False)
            self.toggle_anti_piracy_inputs(False)
        else:
            self.anti_piracy_checkbox.blockSignals(True)
            self.anti_piracy_checkbox.setChecked(True)
            self.anti_piracy_checkbox.blockSignals(False)
            self.toggle_anti_piracy_inputs(True)

    def toggle_anti_piracy_inputs(self, checked):
        if not checked:
            idx = self.drm_level_combo.findData("disabled")
            if idx >= 0:
                self.drm_level_combo.blockSignals(True)
                self.drm_level_combo.setCurrentIndex(idx)
                self.drm_level_combo.blockSignals(False)
        else:
            if self.drm_level_combo.currentData() == "disabled":
                idx = self.drm_level_combo.findData("strict")
                if idx >= 0:
                    self.drm_level_combo.blockSignals(True)
                    self.drm_level_combo.setCurrentIndex(idx)
                    self.drm_level_combo.blockSignals(False)
        self.drm_level_combo.setEnabled(checked)
        self.steam_app_id_input.setEnabled(checked)
        self.store_url_input.setEnabled(checked)
        self.widget_opts_label.setEnabled(checked)
        self.widget_theme_combo.setEnabled(checked)
        self.widget_show_price_chk.setEnabled(checked)
        self.widget_show_desc_chk.setEnabled(checked)
        self.widget_flip_image_chk.setEnabled(checked)
        # ในแดชบอร์ด 3.0 จะอัปเดต Preview สดแบบเรียลไทม์ผ่าน self.preview_widget เสมอ

    def load_presets(self):
        self.presets = {}
        if os.path.exists(PRESETS_FILE):
            try:
                with open(PRESETS_FILE, "r", encoding="utf-8") as f:
                    self.presets = json.load(f)
            except Exception as e:
                print(f"Error loading presets: {e}")
        
        self.mod_name_input.blockSignals(True)
        self.mod_name_input.clear()
        self.mod_name_input.addItems(list(self.presets.keys()))
        self.mod_name_input.setCurrentText("")
        self.mod_name_input.blockSignals(False)

    def save_preset(self, mod_name):
        if not mod_name:
            return
        preset_data = {
            "steam_pattern": self.steam_pattern_input.text().strip(),
            "output_exe": self.out_exe_input.text().strip(),
            "comp_level": self.comp_level_combo.currentIndex(),
            "source_game_dir": self.source_dir_input.text().strip(),
            "anti_piracy_enabled": self.anti_piracy_checkbox.isChecked(),
            "anti_piracy_level": self.drm_level_combo.currentData() or "strict",
            "steam_app_id": self.steam_app_id_input.text().strip(),
            "store_url": self.store_url_input.text().strip(),
            "widget_theme": self.widget_theme_combo.currentIndex(),
            "widget_show_price": self.widget_show_price_chk.isChecked(),
            "widget_show_desc": self.widget_show_desc_chk.isChecked(),
            "widget_flip_image": self.widget_flip_image_chk.isChecked(),
            "files": [{"path": item["path"], "name": item["name"], "type": item["type"], "size": item["size"], "bytes": item["bytes"]} for item in self.file_items]
        }
        
        self.presets[mod_name] = preset_data
        try:
            with open(PRESETS_FILE, "w", encoding="utf-8") as f:
                json.dump(self.presets, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"Error saving presets: {e}")
        
        # Reload combo box items without losing current text
        self.mod_name_input.blockSignals(True)
        current_text = self.mod_name_input.currentText()
        self.mod_name_input.clear()
        self.mod_name_input.addItems(list(self.presets.keys()))
        self.mod_name_input.setCurrentText(current_text)
        self.mod_name_input.blockSignals(False)

    def on_preset_selected(self):
        mod_name = self.mod_name_input.currentText().strip()
        if mod_name in self.presets:
            preset = self.presets[mod_name]
            
            # Populate text fields
            self.steam_pattern_input.setText(preset.get("steam_pattern", ""))
            self.out_exe_input.setText(preset.get("output_exe", ""))
            self.comp_level_combo.setCurrentIndex(preset.get("comp_level", 1))
            source_dir = preset.get("source_game_dir", "")
            if not source_dir or not os.path.isdir(source_dir):
                detected = self.auto_detect_game_dir(preset.get("steam_pattern", ""))
                if detected:
                    source_dir = detected
            self.source_dir_input.setText(source_dir)
            
            ap_enabled = preset.get("anti_piracy_enabled", True)
            self.anti_piracy_checkbox.setChecked(ap_enabled)
            
            saved_level = preset.get("anti_piracy_level", "strict" if ap_enabled else "disabled")
            idx = self.drm_level_combo.findData(saved_level)
            if idx >= 0:
                self.drm_level_combo.setCurrentIndex(idx)
                
            self.steam_app_id_input.setText(preset.get("steam_app_id", ""))
            self.store_url_input.setText(preset.get("store_url", ""))
            self.widget_theme_combo.setCurrentIndex(preset.get("widget_theme", 0))
            self.widget_show_price_chk.setChecked(preset.get("widget_show_price", True))
            self.widget_show_desc_chk.setChecked(preset.get("widget_show_desc", True))
            self.widget_flip_image_chk.setChecked(preset.get("widget_flip_image", False))

            # Populate files table
            self.file_items = []
            saved_files = preset.get("files", [])
            for item in saved_files:
                path = os.path.normpath(item["path"])
                name = item["name"]
                is_dir = item["type"] == "โฟลเดอร์"
                
                # Re-evaluate file status if it exists, otherwise keep saved values
                if os.path.exists(path):
                    size_bytes = 0
                    if is_dir:
                        for root, dirs, files in os.walk(path):
                            for file in files:
                                size_bytes += os.path.getsize(os.path.join(root, file))
                    else:
                        size_bytes = os.path.getsize(path)
                    size_str = self.format_size(size_bytes)
                else:
                    size_bytes = item.get("bytes", 0)
                    size_str = item.get("size", "0 ไบต์")
                
                self.file_items.append({
                    "path": path,
                    "name": name,
                    "type": "โฟลเดอร์" if is_dir else "ไฟล์",
                    "size": size_str,
                    "bytes": size_bytes
                })
                
            self.refresh_table()
            self.update_preview_visuals()

    def browse_source_game_dir(self):
        dir_path = QFileDialog.getExistingDirectory(self, "เลือกโฟลเดอร์เกมต้นฉบับ")
        if dir_path:
            self.source_dir_input.setText(os.path.normpath(dir_path))

    def auto_detect_game_dir(self, pattern):
        if not pattern:
            return ""
        import string
        # 1. ตรวจสอบทุก Drive ใน Windows ตั้งแต่ A: ถึง Z:
        for d in string.ascii_uppercase:
            cand = os.path.normpath(os.path.join(f"{d}:" + os.sep, pattern))
            if os.path.isdir(cand):
                return cand

        # 2. ค้นหาผ่าน Steam Registry และ libraryfolders.vdf
        try:
            import winreg
            import re
            steam_path = ""
            for root_key in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
                for sub_key in [r"Software\Valve\Steam", r"SOFTWARE\WOW6432Node\Valve\Steam"]:
                    for val_name in ["SteamPath", "InstallPath"]:
                        try:
                            with winreg.OpenKey(root_key, sub_key) as k:
                                val, _ = winreg.QueryValueEx(k, val_name)
                                if val and os.path.isdir(val):
                                    steam_path = os.path.normpath(val)
                                    break
                        except Exception:
                            pass
                    if steam_path:
                        break
                if steam_path:
                    break

            if steam_path:
                vdf_path = os.path.join(steam_path, "steamapps", "libraryfolders.vdf")
                if os.path.isfile(vdf_path):
                    with open(vdf_path, "r", encoding="utf-8", errors="ignore") as f:
                        vdf_text = f.read()
                    lib_paths = re.findall(r'"path"\s+"([^"]+)"', vdf_text)
                    base_game_name = os.path.basename(os.path.normpath(pattern))
                    for lp in lib_paths:
                        lp_clean = lp.replace(r"\\", os.sep)
                        cand = os.path.normpath(os.path.join(lp_clean, "steamapps", "common", base_game_name))
                        if os.path.isdir(cand):
                            return cand
        except Exception:
            pass

        return ""

    def compile_extractor_stub(self):
        extractor_script = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "extractor.py"))
        if not os.path.exists(extractor_script):
            QMessageBox.critical(self, "ข้อผิดพลาด", f"ไม่พบไฟล์ต้นฉบับ extractor.py ที่ตำแหน่ง:\n{extractor_script}")
            return

        bin_dir = os.path.dirname(self.extractor_stub_path)
        os.makedirs(bin_dir, exist_ok=True)

        self.compile_stub_btn.setEnabled(False)
        self.log("กำลังเริ่มคอมไพล์โครงระบบติดตั้งหลัก...")
        
        self.compile_worker = CompileWorker(extractor_script, bin_dir)
        self.compile_worker.status_update.connect(self.log)
        self.compile_worker.compile_complete.connect(self.on_compile_complete)
        self.compile_worker.start()

    def on_compile_complete(self, success, message):
        self.compile_stub_btn.setEnabled(True)
        if success:
            QMessageBox.information(self, "สำเร็จ", "คอมไพล์โครงระบบติดตั้งหลักสำเร็จแล้ว!")
            self.log("สำเร็จ: สร้างไฟล์ extractor.exe เรียบร้อยและจัดเก็บในโฟลเดอร์ bin/")
            self.check_stub_status()
        else:
            QMessageBox.critical(self, "ข้อผิดพลาด", f"การคอมไพล์ล้มเหลว:\n{message}")
            self.log(f"ข้อผิดพลาด: {message}")

    def browse_output_exe(self):
        filename, _ = QFileDialog.getSaveFileName(self, "เซฟไฟล์ติดตั้ง EXE", "install_mod.exe", "Executable files (*.exe)")
        if filename:
            self.out_exe_input.setText(os.path.normpath(filename))

    def browse_add_files(self):
        dialog = QFileDialog(self)
        dialog.setFileMode(QFileDialog.FileMode.ExistingFiles)
        if dialog.exec():
            selected_files = dialog.selectedFiles()
            self.add_dropped_files(selected_files)

    def add_dropped_files(self, paths):
        for path in paths:
            path = os.path.normpath(path)
            if any(item["path"] == path for item in self.file_items):
                continue

            name = os.path.basename(path)
            is_dir = os.path.isdir(path)
            
            size_bytes = 0
            if is_dir:
                for root, dirs, files in os.walk(path):
                    for file in files:
                        size_bytes += os.path.getsize(os.path.join(root, file))
            else:
                size_bytes = os.path.getsize(path)

            size_str = self.format_size(size_bytes)
            
            item_data = {
                "path": path,
                "name": name,
                "type": "โฟลเดอร์" if is_dir else "ไฟล์",
                "size": size_str,
                "bytes": size_bytes
            }
            self.file_items.append(item_data)
            
        self.refresh_table()

    def format_size(self, size_bytes):
        if size_bytes < 1024:
            return f"{size_bytes} ไบต์"
        elif size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.2f} KB"
        else:
            return f"{size_bytes / (1024 * 1024):.2f} MB"

    def refresh_table(self):
        self.table_widget.setRowCount(0)
        total_bytes = 0
        
        for idx, item in enumerate(self.file_items):
            total_bytes += item["bytes"]
            self.table_widget.insertRow(idx)
            self.table_widget.setItem(idx, 0, QTableWidgetItem(item["name"]))
            self.table_widget.setItem(idx, 1, QTableWidgetItem(item["type"]))
            self.table_widget.setItem(idx, 2, QTableWidgetItem(item["path"]))
            self.table_widget.setItem(idx, 3, QTableWidgetItem(item["size"]))
            
        self.total_size_label.setText(f"ขนาดรวม: {self.format_size(total_bytes)}")

    def remove_selected_file(self):
        selected_ranges = self.table_widget.selectedRanges()
        if not selected_ranges:
            return
            
        indices_to_remove = []
        for r in selected_ranges:
            for row in range(r.topRow(), r.bottomRow() + 1):
                indices_to_remove.append(row)
                
        indices_to_remove = sorted(list(set(indices_to_remove)), reverse=True)
        for idx in indices_to_remove:
            if idx < len(self.file_items):
                self.file_items.pop(idx)
                
        self.refresh_table()

    def clear_file_list(self):
        self.file_items.clear()
        self.refresh_table()

    def build_installer(self):
        mod_name = self.mod_name_input.currentText().strip()
        if not mod_name:
            QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "กรุณาระบุชื่อม็อด")
            return

        steam_pattern = self.steam_pattern_input.text().strip()
        if not steam_pattern:
            QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "กรุณาระบุโครงสร้างเส้นทางปลายทางของเกม Steam")
            return

        output_path = self.out_exe_input.text().strip()
        if not output_path:
            QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "กรุณาระบุตำแหน่งที่จะบันทึกไฟล์ติดตั้ง")
            return

        if not self.file_items:
            QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "กรุณาเลือกไฟล์หรือโฟลเดอร์ที่จะนำมาบีบอัดอย่างน้อย 1 รายการ")
            return

        if not os.path.exists(self.extractor_stub_path):
            QMessageBox.critical(self, "ข้อผิดพลาด", f"ไม่พบไฟล์ตัวติดตั้งหลักที่: {self.extractor_stub_path}")
            return

        # ตรวจสอบรหัสเกมบน Steam หากเปิดใช้งานการเช็กเกมเถื่อน
        if self.anti_piracy_checkbox.isChecked():
            app_id_str = self.steam_app_id_input.text().strip()
            if not app_id_str:
                QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "กรุณาระบุ Steam App ID สำหรับการตรวจสอบลิขสิทธิ์")
                return
            if not app_id_str.isdigit():
                QMessageBox.critical(self, "ข้อผิดพลาดในการตรวจสอบ", "Steam App ID ต้องเป็นตัวเลขเท่านั้น")
                return

        # ตรวจสอบตำแหน่งโฟลเดอร์เกมต้นฉบับสำหรับผูกกุญแจความปลอดภัย Asset-Bound (จำเป็นเฉพาะโหมด Strict)
        drm_level = (self.drm_level_combo.currentData() or "relaxed") if self.anti_piracy_checkbox.isChecked() else "disabled"
        source_game_dir = self.source_dir_input.text().strip()
        if not source_game_dir and drm_level == "strict":
            source_game_dir = self.auto_detect_game_dir(steam_pattern)
            if source_game_dir:
                self.source_dir_input.setText(source_game_dir)
                self.log(f"ตรวจพบโฟลเดอร์เกมต้นฉบับอัตโนมัติ: {source_game_dir}")
            else:
                reply = QMessageBox.warning(
                    self,
                    "ไม่พบโฟลเดอร์เกมต้นฉบับ",
                    "โหมดเข้มงวด (Strict) จำเป็นต้องใช้ไฟล์ .exe ของเกมต้นฉบับเพื่อผูกกุญแจความปลอดภัย (Asset-Bound Cryptography)\n\n"
                    "หากต้องการให้รองรับการอัปเดตเกมโดยไม่ต้องผูกกับไฟล์ .exe แนะนำให้เปลี่ยนระดับความเข้มงวดเป็น 'มาตรฐาน/ผ่อนปรน (Relaxed)'\n\n"
                    "คุณต้องการยกเลิกเพื่อเลือก 'โฟลเดอร์เกมต้นฉบับ' ก่อนหรือไม่?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.Yes
                )
                if reply == QMessageBox.StandardButton.Yes:
                    return
                self.log("คำเตือน: ยืนยันการบิลด์โดยไม่มีโฟลเดอร์เกมต้นฉบับ (จะใช้ Context เริ่มต้น)")

        # บันทึกพรีเซ็ตอัตโนมัติเมื่อสร้างตัวติดตั้งม็อด
        self.save_preset(mod_name)

        self.log(f"กำลังเตรียมการบิลด์ตัวติดตั้งม็อด: {mod_name}...")
        self.build_btn.setEnabled(False)
        QApplication.processEvents()

        # เลือกความแรงในการบีบอัด Zstandard ตามความต้องการของผู้ใช้
        comp_idx = self.comp_level_combo.currentIndex()
        if comp_idx == 0:
            zstd_level = 3
            self.log("โหมดบีบอัด: เน้นเร็วที่สุด (Zstandard Level 3)")
        elif comp_idx == 1:
            zstd_level = 12
            self.log("โหมดบีบอัด: สมดุล/ทั่วไป (Zstandard Level 12)")
        else:
            zstd_level = 19
            self.log("โหมดบีบอัด: บีบอัดขั้นสุด (Zstandard Level 19)")

        # เลือกธีม
        theme_idx = self.widget_theme_combo.currentIndex()
        if theme_idx == 0:
            widget_theme = "steam"
        elif theme_idx == 1:
            widget_theme = "cyberpunk"
        else:
            widget_theme = "midnight"

        self.pack_worker = PackInstallerWorker(
            mod_name=mod_name,
            steam_pattern=steam_pattern,
            file_items=self.file_items.copy(),
            output_path=output_path,
            extractor_stub_path=self.extractor_stub_path,
            comp_level=zstd_level,
            anti_piracy_enabled=self.anti_piracy_checkbox.isChecked(),
            anti_piracy_level=self.drm_level_combo.currentData() or "strict",
            source_game_dir=source_game_dir,
            steam_app_id=self.steam_app_id_input.text().strip(),
            store_url=self.store_url_input.text().strip(),
            widget_theme=widget_theme,
            widget_show_price=self.widget_show_price_chk.isChecked(),
            widget_show_desc=self.widget_show_desc_chk.isChecked(),
            widget_flip_image=self.widget_flip_image_chk.isChecked()
        )
        self.pack_worker.status_update.connect(self.log)
        self.pack_worker.pack_complete.connect(self.on_pack_complete)
        self.pack_worker.start()

    def on_pack_complete(self, success, message):
        self.build_btn.setEnabled(True)
        if success:
            self.log("สำเร็จ: สร้างไฟล์ติดตั้งม็อดเสร็จสมบูรณ์!")
            QMessageBox.information(self, "สำเร็จ", f"สร้างไฟล์ติดตั้งม็อดสำเร็จเรียบร้อยที่ตำแหน่ง:\n{self.out_exe_input.text().strip()}")
        else:
            self.log(f"ข้อผิดพลาด: {message}")
            QMessageBox.critical(self, "ข้อผิดพลาด", f"ไม่สามารถสร้างไฟล์ติดตั้งม็อดได้:\n{message}")

def main():
    app = QApplication(sys.argv)
    window = PackerWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
