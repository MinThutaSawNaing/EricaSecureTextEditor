# Erica Secure Text Editor v3.6 - Rust-backed organization token security
import sys, os, json, secrets, re, hmac, ctypes, base64, subprocess
import hashlib
import threading
from erica_storage import (
    CryptoIntegrityError,
    atomic_write,
    decrypt_password_bytes,
    derive_key_native,
    encrypt_password_bytes,
    hmac_sha256_native,
    password_strength,
    sha256_native,
    validate_encrypted,
)
from erica_wordcount import DocumentWordCounter
from erica_tasks import run_background_task
from erica_formatting import FontToolbar
from erica_tables import TableToolbar, ensure_visible_table_borders
import erica_organization as organization
from erica_organization_ui import OrganizationTokenDialog
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QFileDialog, QInputDialog,
    QMessageBox, QLineEdit, QStatusBar, QLabel, QDialog, QColorDialog,
    QVBoxLayout, QProgressBar, QPushButton, QTabWidget, QTextBrowser
)
from PyQt6.QtGui import QFont, QIcon, QAction, QActionGroup, QTextCharFormat, QTextCursor, QTextListFormat, QTextBlockFormat, QBrush, QColor, QDesktopServices
from PyQt6.QtGui import QTextDocumentFragment, QTextTableFormat, QTextFrameFormat, QTextTableCellFormat, QTextLength
from PyQt6.QtCore import Qt, QTimer, QUrl, QMimeData, QThread

# Constants
def ensure_windows_supported():
    if not sys.platform.startswith('win'):
        raise SystemExit("Erica Secure Text Editor is now supported on Windows only.")


def get_config_path():
    appdata = os.getenv('APPDATA') or os.getenv('LOCALAPPDATA')
    if appdata:
        return os.path.join(appdata, 'SecureText')
    return os.path.join(os.path.expanduser('~'), 'AppData', 'Roaming', 'SecureText')


CONFIG_PATH = get_config_path()
CONFIG_FILE = os.path.join(CONFIG_PATH, 'config.json')
RECOVERY_FILE = os.path.join(CONFIG_PATH, 'recovery.enc')
DEFAULT_TIMEOUT = 60 * 60  # 1 hour
CLIPBOARD_CLEAR_TIME = 300 * 1000  # 5 minutes in milliseconds
DEFAULT_FONT_SIZE = 12
IMAGE_MAGIC = b"ERICAIMG1"
APP_VERSION = "3.6"
DOCUMENT_EXTENSION = ".erica"
LEGACY_DOCUMENT_EXTENSION = ".enc"
OPEN_DOCUMENT_FILTER = "Erica Secure Files (*.erica *.enc);;Legacy Encrypted Files (*.enc)"
SAVE_DOCUMENT_FILTER = "Erica Secure Files (*.erica)"
WINDOWS_APP_ID = f"MinThutaSawNaing.EricaSecureTextEditor.{APP_VERSION}"
RECENT_FILES_LIMIT = 10
RECOVERY_AUTOSAVE_INTERVAL_MS = 60 * 1000
_CRYPTO_CACHE = None
_TEST_RECOVERY_KEY_PROTECTOR = None
_TEST_RECOVERY_KEY_UNPROTECTOR = None
_TEST_HARDEN_PRIVATE_FILE_HOOK = None


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    try:
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)


def _bytes_to_blob(data: bytes):
    buffer = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    return blob, buffer


def _blob_to_bytes(blob) -> bytes:
    if not blob.cbData:
        return b""
    return ctypes.string_at(blob.pbData, blob.cbData)


def protect_local_secret(secret: str) -> str:
    if _TEST_RECOVERY_KEY_PROTECTOR is not None:
        return _TEST_RECOVERY_KEY_PROTECTOR(secret)

    secret_bytes = secret.encode("utf-8")
    if not sys.platform.startswith('win') or not hasattr(ctypes, "windll"):
        return base64.b64encode(secret_bytes).decode("ascii")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, in_buffer = _bytes_to_blob(secret_bytes)
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    ):
        raise ctypes.WinError()

    try:
        return base64.b64encode(_blob_to_bytes(out_blob)).decode("ascii")
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
        in_buffer.value = b"\x00" * len(secret_bytes)


def unprotect_local_secret(protected_secret: str) -> str:
    if _TEST_RECOVERY_KEY_UNPROTECTOR is not None:
        return _TEST_RECOVERY_KEY_UNPROTECTOR(protected_secret)

    protected_bytes = base64.b64decode(protected_secret.encode("ascii"))
    if not sys.platform.startswith('win') or not hasattr(ctypes, "windll"):
        return protected_bytes.decode("utf-8")

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, in_buffer = _bytes_to_blob(protected_bytes)
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    ):
        raise ctypes.WinError()

    try:
        return _blob_to_bytes(out_blob).decode("utf-8")
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
        in_buffer.value = b"\x00" * len(protected_bytes)


def is_safe_external_url(url: str) -> bool:
    parsed = QUrl(url)
    if not parsed.isValid() or parsed.isLocalFile():
        return False
    return parsed.scheme().lower() in {"http", "https"} and bool(parsed.host())


def harden_private_file(path):
    if _TEST_HARDEN_PRIVATE_FILE_HOOK is not None:
        _TEST_HARDEN_PRIVATE_FILE_HOOK(path)
        return

    if not path or not os.path.exists(path):
        return

    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

    if not sys.platform.startswith('win'):
        return

    username = os.getenv("USERNAME") or os.getlogin()
    try:
        subprocess.run(
            [
                "icacls",
                path,
                "/inheritance:r",
                "/grant:r",
                f"{username}:(R,W)",
            ],
            capture_output=True,
            check=False,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def set_windows_app_id():
    if not sys.platform.startswith('win'):
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(WINDOWS_APP_ID)
    except Exception:
        pass


def ensure_document_extension(path):
    root, ext = os.path.splitext(path)
    if ext:
        return path
    return f"{root}{DOCUMENT_EXTENSION}"


def get_crypto():
    global _CRYPTO_CACHE
    if _CRYPTO_CACHE is None:
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding, hashes, hmac as crypto_hmac
        from cryptography.hazmat.backends import default_backend

        _CRYPTO_CACHE = {
            "PBKDF2HMAC": PBKDF2HMAC,
            "Cipher": Cipher,
            "algorithms": algorithms,
            "modes": modes,
            "padding": padding,
            "hashes": hashes,
            "crypto_hmac": crypto_hmac,
            "default_backend": default_backend,
        }
    return _CRYPTO_CACHE



# Cryptography Functions (Rust-backed native implementation)
def derive_key(password: str, salt: bytes) -> bytes:
    return derive_key_native(password, salt)

def compute_hmac(key: bytes, data: bytes) -> bytes:
    return hmac_sha256_native(key, data)

def encrypt_text(plain: str, password: str) -> bytes:
    return encrypt_bytes(plain.encode(), password)

def decrypt_text(data: bytes, password: str) -> str:
    return decrypt_bytes(data, password).decode()

def encrypt_bytes(raw: bytes, password: str) -> bytes:
    return encrypt_password_bytes(raw, password)

def decrypt_bytes(data: bytes, password: str) -> bytes:
    validate_encrypted(data)
    try:
        return decrypt_password_bytes(data, password)
    except CryptoIntegrityError as exc:
        raise IntegrityError("Integrity check failed.") from exc

def write_encrypted_document(path, html, password):
    if isinstance(password, tuple):
        organization.write_file(path, html.encode('utf-8'), password)
    else:
        verify_destination_mode(path, password)
        encrypted = encrypt_text(html, password)
        atomic_write(path, encrypted, read_only=True, encrypted=True)


def read_encrypted_document(path, password):
    if isinstance(password, tuple):
        return organization.read_file(path, password).decode('utf-8')
    with open(path, 'rb') as handle:
        data = handle.read()
    if organization.is_organization_data(data):
        raise ValueError("This file requires the original organization token pair.")
    return decrypt_text(data, password)


def file_uses_organization(path):
    return organization.file_uses_organization(path)


def verify_destination_mode(path, credential):
    """Never silently convert an existing file or replace another organization's file.

    This protects ordinary UI use, not malicious concurrent filesystem replacement.
    Save As to a new filename is the explicit way to convert a decrypted document.
    """
    organization.verify_destination(path, credential)


def write_encrypted_image(image_path, encrypted_path, password):
    if not isinstance(password, tuple):
        verify_destination_mode(encrypted_path, password)
    with open(image_path, 'rb') as handle:
        payload = pack_image_payload(handle.read(), os.path.splitext(image_path)[1])
    if isinstance(password, tuple):
        organization.write_file(encrypted_path, payload, password)
    else:
        encrypted = encrypt_bytes(payload, password)
        atomic_write(encrypted_path, encrypted, read_only=True, encrypted=True)


def read_encrypted_image(path, password):
    if isinstance(password, tuple):
        return unpack_image_payload(organization.read_file(path, password))
    with open(path, 'rb') as handle:
        data = handle.read()
    if organization.is_organization_data(data):
        raise ValueError("This image requires the original organization token pair.")
    return unpack_image_payload(decrypt_bytes(data, password))


def pack_image_payload(image_bytes: bytes, extension: str) -> bytes:
    ext_bytes = extension.encode("utf-8")
    if len(ext_bytes) > 255:
        raise ValueError("Image extension is too long.")
    return IMAGE_MAGIC + bytes([len(ext_bytes)]) + ext_bytes + image_bytes

def unpack_image_payload(payload: bytes):
    if not payload.startswith(IMAGE_MAGIC) or len(payload) <= len(IMAGE_MAGIC):
        raise ValueError("Invalid encrypted image format.")
    ext_len_index = len(IMAGE_MAGIC)
    ext_len = payload[ext_len_index]
    data_start = ext_len_index + 1 + ext_len
    if data_start > len(payload):
        raise ValueError("Corrupted encrypted image payload.")
    extension = payload[ext_len_index + 1:data_start].decode("utf-8")
    return extension, payload[data_start:]

# Config Management
def load_config():
    if not os.path.exists(CONFIG_FILE):
        return {}
    try:
        with open(CONFIG_FILE, 'r') as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return {}

def save_config(data):
    # Never replace unreadable settings with defaults: they may hold the only
    # protected organization tokens or recovery key available on this account.
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r') as handle:
                existing = json.load(handle)
            if not isinstance(existing, dict):
                raise ValueError("Configuration root is not an object.")
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError(
                "Existing configuration is unreadable or damaged. It was not overwritten. "
                "Restore a trusted backup before continuing."
            ) from exc
    os.makedirs(CONFIG_PATH, exist_ok=True)
    atomic_write(CONFIG_FILE, json.dumps(data).encode("utf-8"))
    harden_private_file(CONFIG_FILE)


def get_organization_tokens():
    protected = load_config().get("organization_tokens_protected")
    if not protected:
        raise ValueError("Configure both organization tokens under Security > Configure Organization Tokens first.")
    try:
        return organization.unprotect_tokens(protected)
    except Exception as exc:
        raise ValueError(
            "Saved organization tokens cannot be unlocked by this Windows account. "
            "Reconfigure the original token pair; credentials were not replaced."
        ) from exc


def save_organization_tokens(tokens, checks):
    organization.validate_check_values(tokens[0], checks[0], tokens[1], checks[1])
    protected = organization.protect_tokens(tokens)
    config = load_config()
    config["organization_tokens_protected"] = protected
    config["encryption_mode"] = "organization"
    save_config(config)


def remove_organization_tokens():
    config = load_config()
    config.pop("organization_tokens_protected", None)
    config["encryption_mode"] = "password"
    save_config(config)

def load_theme():
    return load_config().get("theme", "dark")

def save_theme(mode):
    config = load_config()
    config["theme"] = mode
    save_config(config)

def get_recent_files():
    return [path for path in load_config().get("recent_files", []) if os.path.exists(path)]

def save_recent_file(path):
    if not path:
        return
    config = load_config()
    recent_files = [item for item in config.get("recent_files", []) if item != path and os.path.exists(item)]
    recent_files.insert(0, path)
    config["recent_files"] = recent_files[:RECENT_FILES_LIMIT]
    save_config(config)

def get_last_session_files():
    return [path for path in load_config().get("last_session_files", []) if os.path.exists(path)]

def save_last_session_files(paths):
    config = load_config()
    unique_paths = []
    for path in paths:
        if path and path not in unique_paths and os.path.exists(path):
            unique_paths.append(path)
    config["last_session_files"] = unique_paths
    save_config(config)

def get_recovery_key():
    config = load_config()
    protected_recovery_key = config.get("recovery_key_protected")
    if protected_recovery_key:
        try:
            return unprotect_local_secret(protected_recovery_key)
        except Exception:
            config.pop("recovery_key_protected", None)

    legacy_recovery_key = config.pop("recovery_key", None)
    recovery_key = legacy_recovery_key
    if not recovery_key:
        recovery_key = secrets.token_hex(32)

    config["recovery_key_protected"] = protect_local_secret(recovery_key)
    save_config(config)
    return recovery_key

def check_password_strength(password):
    return password_strength(password)

class IntegrityError(Exception):
    pass

class PasswordDialog(QDialog):
    def __init__(self, parent=None, require_confirmation=False):
        super().__init__(parent)
        self.require_confirmation = require_confirmation
        self.setWindowTitle("Set Encryption Password")
        self.setFixedWidth(260)
        layout = QVBoxLayout(self)
        
        self.input = QLineEdit(self)
        self.input.setEchoMode(QLineEdit.EchoMode.Password)
        self.input.setPlaceholderText("Enter your password...")
        layout.addWidget(self.input)

        if self.require_confirmation:
            self.confirm_input = QLineEdit(self)
            self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_input.setPlaceholderText("Confirm your password...")
            layout.addWidget(self.confirm_input)
            self.confirm_input.textChanged.connect(self.evaluate)
        else:
            self.confirm_input = None
        
        self.strength_bar = QProgressBar(self)
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setTextVisible(True)
        self.strength_bar.setStyleSheet("""
            QProgressBar {
                border: 1px solid #bbb;
                border-radius: 4px;
                text-align: center;
                font-size: 10px;
                height: 12px;
            }
            QProgressBar::chunk {
                background-color: #007acc;
                border-radius: 3px;
            }
        """)
        layout.addWidget(self.strength_bar)
        
        self.ok = QPushButton("OK", self)
        self.ok.setCursor(Qt.CursorShape.PointingHandCursor)
        layout.addWidget(self.ok)
        
        self.input.textChanged.connect(self.evaluate)
        self.ok.clicked.connect(self.handle_accept)

    def evaluate(self):
        score = check_password_strength(self.input.text())
        self.strength_bar.setValue(score)
        if self.require_confirmation and self.confirm_input and self.input.text() != self.confirm_input.text():
            self.strength_bar.setFormat("Passwords do not match")
        else:
            self.strength_bar.setFormat(f"{score}% Strength")

    def handle_accept(self):
        if self.require_confirmation and self.confirm_input and self.input.text() != self.confirm_input.text():
            QMessageBox.warning(self, "Password Mismatch", "The passwords do not match.")
            return
        self.accept()

    def get_password(self):
        return self.input.text() if self.exec() else None
# Add this new class definition
class ClickableTextBrowser(QTextBrowser):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setOpenLinks(False)  # Disable default Qt link opening (Ctrl+Click)
        self.setMouseTracking(True) # Enable mouse move events even when no button is pressed
        self.setReadOnly(False) # Ensure it's editable by default
        self.setUndoRedoEnabled(True)

    def mouseReleaseEvent(self, event):
        # This method is called when a mouse button is released
        if event.button() == Qt.MouseButton.LeftButton:
            # Check if the mouse was released over an anchor (link)
            anchor = self.anchorAt(event.pos())
            if anchor:
                if is_safe_external_url(anchor):
                    QDesktopServices.openUrl(QUrl(anchor))
                else:
                    QMessageBox.warning(self, "Blocked Link", "Only http:// and https:// links can be opened.")
                return  # Consume the event so the text editor doesn't process it further
        # For any other mouse release event (e.g., not on a link, or right-click),
        # pass it to the base class to handle text selection, etc.
        super().mouseReleaseEvent(event)

    def mouseMoveEvent(self, event):
        # This method is called when the mouse moves over the widget
        # Check if the mouse is currently over an anchor (link)
        anchor = self.anchorAt(event.pos())
        if anchor:
            # If over a link, set the cursor to a pointing hand
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        else:
            # Otherwise, set the cursor back to the I-beam (text editing) cursor
            self.setCursor(Qt.CursorShape.IBeamCursor)
        # Pass the event to the base class for default mouse move handling
        super().mouseMoveEvent(event)

    @staticmethod
    def _table_cells_in_order(table):
        cells = []
        seen = set()
        for row in range(table.rows()):
            for col in range(table.columns()):
                cell = table.cellAt(row, col)
                key = (cell.row(), cell.column())
                if key not in seen:
                    seen.add(key)
                    cells.append(cell)
        return cells

    def keyPressEvent(self, event):
        key = event.key()
        modifiers = event.modifiers()
        if not self.isReadOnly() and key in (Qt.Key.Key_Tab, Qt.Key.Key_Backtab):
            cursor = self.textCursor()
            table = cursor.currentTable()
            if table is not None:
                if modifiers == Qt.KeyboardModifier.ControlModifier:
                    cursor.insertText("\t")
                    self.setTextCursor(cursor)
                    event.accept()
                    return
                backward = (
                    key == Qt.Key.Key_Backtab
                    or bool(modifiers & Qt.KeyboardModifier.ShiftModifier)
                )
                cells = self._table_cells_in_order(table)
                current = table.cellAt(cursor)
                current_key = (current.row(), current.column())
                index = next(
                    (i for i, cell in enumerate(cells) if (cell.row(), cell.column()) == current_key),
                    0,
                )
                if backward:
                    if index > 0:
                        self.setTextCursor(cells[index - 1].firstCursorPosition())
                else:
                    if index + 1 < len(cells):
                        self.setTextCursor(cells[index + 1].firstCursorPosition())
                    else:
                        table.appendRows(1)
                        self.setTextCursor(table.cellAt(table.rows() - 1, 0).firstCursorPosition())
                        self.document().setModified(True)
                self.ensureCursorVisible()
                event.accept()
                return
        super().keyPressEvent(event)



class RecoverySaveWorker(QThread):
    """Own only immutable snapshot data; never access an editor or other widget."""

    def __init__(self, snapshot, key, directory, path, commit_lock):
        super().__init__()
        self.snapshot = snapshot
        self.key = key
        self.directory = directory
        self.path = path
        self.commit_lock = commit_lock
        self.cancelled = threading.Event()
        self.succeeded = False

    def run(self):
        try:
            encrypted = encrypt_bytes(self.snapshot, self.key)
            # Clear invalidates even an encryption that is already in progress.
            # Its removal shares this lock with commit, so it always wins.
            with self.commit_lock:
                if self.cancelled.is_set():
                    return
                os.makedirs(self.directory, exist_ok=True)
                atomic_write(self.path, encrypted, encrypted=True)
                harden_private_file(self.path)
                self.succeeded = True
        except Exception:
            # Periodic recovery has always been best effort and silent.
            pass
        finally:
            self.snapshot = None
            self.key = None


class MainWindow(QMainWindow):
    def __init__(self, initial_file=None):
        super().__init__()
        self.setWindowTitle(f"Erica Secure Text Editor {APP_VERSION}")
        self.app_icon = QIcon(resource_path("icon.ico"))
        self.setWindowIcon(self.app_icon)
        self.resize(1000, 650)
        app = QApplication.instance()
        app.setWindowIcon(self.app_icon)

        # Initialize UI components
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.on_tab_changed)
        self.setCentralWidget(self.tabs)

        self.open_documents = []  # {'editor': QTextEdit, 'path': str or None, 'password': str or None}
        self.timeout_seconds = DEFAULT_TIMEOUT
        self.remaining_time = self.timeout_seconds
        self.timeout_shutdown_in_progress = False
        self._file_task_running = False
        self.is_restoring_recovery = False
        self._recovery_worker = None
        self._recovery_worker_digest = None
        self._recovery_saved_digest = None
        self._recovery_saved_signature = None
        self._recovery_worker_signature = None
        self._recovery_commit_lock = threading.Lock()
        self._recovery_closing = False
        self.recent_files_menu = None
        self.encryption_mode = load_config().get("encryption_mode", "password")
        if self.encryption_mode not in {"password", "organization"}:
            self.encryption_mode = "password"

        # Setup timers
        self.timeout_timer = QTimer()
        self.timeout_timer.timeout.connect(self.handle_timeout_tick)
        self.clipboard_clear_timer = QTimer()
        self.clipboard_clear_timer.setSingleShot(True)
        self.clipboard_clear_timer.timeout.connect(self.clear_clipboard)
        self.recovery_timer = QTimer()
        self.recovery_timer.timeout.connect(self.queue_recovery_snapshot)

        self.init_menu()
        self.init_status()
        # Keep the existing command helpers offscreen. Formatting is exposed
        # through the editor context menu, not extra rows in the main window.
        self.font_toolbar = FontToolbar(self)
        self.table_toolbar = TableToolbar(self)
        self.font_toolbar.hide()
        self.table_toolbar.hide()
        self.set_theme(load_theme())

        # Show an empty editor first so the window can render quickly even on low-RAM devices.
        self.add_new_tab()
        self.refresh_recent_files_menu()
        self.try_restore_recovery_snapshot()
        if initial_file:
            QTimer.singleShot(0, lambda: self.open_file(initial_file))

        self.recovery_timer.start(RECOVERY_AUTOSAVE_INTERVAL_MS)
        self.reset_idle_timer()

    # Properties
    @property
    def current_editor(self):
        current_index = self.tabs.currentIndex()
        if current_index == -1 or not self.open_documents or current_index >= len(self.open_documents):
            return None
        return self.open_documents[current_index]['editor']

    @property
    def current_file_path(self):
        current_index = self.tabs.currentIndex()
        if current_index == -1 or not self.open_documents or current_index >= len(self.open_documents):
            return None
        return self.open_documents[current_index]['path']

    def set_current_file_path(self, path):
        current_index = self.tabs.currentIndex()
        if current_index != -1 and self.open_documents and current_index < len(self.open_documents):
            self.open_documents[current_index]['path'] = path
            self.tabs.setTabText(current_index, os.path.basename(path) if path else "Untitled")

    def set_current_password(self, password):
        current_index = self.tabs.currentIndex()
        if current_index != -1 and self.open_documents and current_index < len(self.open_documents):
            self.open_documents[current_index]['password'] = None

    def get_current_password(self):
        return None

    # Text Formatting Methods
    def apply_bold(self):
        self.font_toolbar.toggle_bold()

    def apply_italic(self):
        self.font_toolbar.toggle_italic()

    def increase_font_size(self):
        self.font_toolbar.increase_font_size()

    def decrease_font_size(self):
        self.font_toolbar.decrease_font_size()

    def apply_bullet_list(self):
        editor = self.current_editor
        if not editor:
            return
        try:
            cursor = editor.textCursor()
            cursor.createList(QTextListFormat.Style.ListDisc)
            editor.setTextCursor(cursor)
            # print("Bullet list applied successfully.") # Optional: for debugging
        except Exception as e:
            QMessageBox.critical(self, "Formatting Error", f"Failed to apply bullet list: {e}")
            import traceback
            traceback.print_exc()

    def apply_numbered_list(self):
        editor = self.current_editor
        if not editor:
            return
        try:
            cursor = editor.textCursor()
            cursor.createList(QTextListFormat.Style.ListDecimal)
            editor.setTextCursor(cursor)
            # print("Numbered list applied successfully.") # Optional: for debugging
        except Exception as e:
            QMessageBox.critical(self, "Formatting Error", f"Failed to apply numbered list: {e}")
            import traceback
            traceback.print_exc()

    def openExternalLink(self, url):
        """Open clicked links in default browser"""
        if not is_safe_external_url(url):
            QMessageBox.warning(self, "Blocked Link", "Only http:// and https:// links can be opened.")
            return
        QDesktopServices.openUrl(QUrl(url))

    def insert_table(self):
        editor = self.current_editor
        if not editor or editor.isReadOnly():
            return

        rows, ok = QInputDialog.getInt(self, "Insert Table", "Rows:", 2, 1, 20)
        if not ok:
            return

        columns, ok = QInputDialog.getInt(self, "Insert Table", "Columns:", 2, 1, 10)
        if not ok:
            return

        try:
            cursor = editor.textCursor()
            table_format = QTextTableFormat()
            table_format.setBorder(1)
            table_format.setBorderStyle(QTextFrameFormat.BorderStyle.BorderStyle_Solid)
            table_format.setBorderCollapse(False)
            table_format.setBorderBrush(QBrush(QColor("#6c757d")))
            table_format.setCellPadding(6)
            table_format.setCellSpacing(0)
            table_format.setWidth(QTextLength(QTextLength.Type.PercentageLength, 100))
            table_format.setColumnWidthConstraints([
                QTextLength(QTextLength.Type.PercentageLength, 100 / columns)
                for _ in range(columns)
            ])
            table_format.setHeaderRowCount(1 if rows > 1 else 0)
            cursor.beginEditBlock()
            table = cursor.insertTable(rows, columns, table_format)
            cursor.endEditBlock()
            # textCursor() returns a copy; document insertion alone leaves the
            # widget's cursor after the table rather than in an editable cell.
            editor.setTextCursor(table.cellAt(0, 0).firstCursorPosition())
            editor.setFocus()
            editor.ensureCursorVisible()
            editor.document().setModified(True)
        except Exception as e:
            QMessageBox.critical(self, "Formatting Error", f"Failed to insert table: {e}")

    def get_current_table(self):
        editor = self.current_editor
        if not editor or editor.isReadOnly():
            return None, None

        cursor = editor.textCursor()
        table = cursor.currentTable()
        if table is None:
            QMessageBox.information(self, "Table", "Place the cursor inside a table first.")
            return None, None

        return table, table.cellAt(cursor)

    def get_current_table_selection(self):
        table, _ = self.get_current_table()
        if table is None:
            return None

        cursor = self.current_editor.textCursor()
        start = max(table.firstPosition() - 1, 0)
        end = table.lastPosition() + 1
        cursor.setPosition(start)
        cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
        return cursor

    def insert_table_row_above(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        table.insertRows(cell.row(), 1)
        self.current_editor.document().setModified(True)

    def insert_table_row_below(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        table.insertRows(cell.row() + cell.rowSpan(), 1)
        self.current_editor.document().setModified(True)

    def delete_table_row(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        if table.rows() <= 1:
            self.delete_current_table()
            return
        row = cell.row()
        table.removeRows(row, 1)
        self.current_editor.setTextCursor(table.cellAt(min(row, table.rows() - 1), 0).firstCursorPosition())
        self.current_editor.document().setModified(True)

    def insert_table_column_left(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        cursor = self.current_editor.textCursor()
        cursor.beginEditBlock()
        table.insertColumns(cell.column(), 1)
        self._balance_table_columns(table)
        cursor.endEditBlock()
        self.current_editor.document().setModified(True)

    def insert_table_column_right(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        cursor = self.current_editor.textCursor()
        cursor.beginEditBlock()
        table.insertColumns(cell.column() + cell.columnSpan(), 1)
        self._balance_table_columns(table)
        cursor.endEditBlock()
        self.current_editor.document().setModified(True)

    def delete_table_column(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        if table.columns() <= 1:
            self.delete_current_table()
            return
        column = cell.column()
        cursor = self.current_editor.textCursor()
        cursor.beginEditBlock()
        table.removeColumns(column, 1)
        self._balance_table_columns(table)
        cursor.endEditBlock()
        self.current_editor.setTextCursor(table.cellAt(0, min(column, table.columns() - 1)).firstCursorPosition())
        self.current_editor.document().setModified(True)

    def _balance_table_columns(self, table):
        table_format = table.format()
        table_format.setColumnWidthConstraints([
            QTextLength(QTextLength.Type.PercentageLength, 100 / table.columns())
            for _ in range(table.columns())
        ])
        table.setFormat(table_format)

    def delete_current_table(self):
        selection_cursor = self.get_current_table_selection()
        if selection_cursor is None:
            return
        selection_cursor.beginEditBlock()
        selection_cursor.removeSelectedText()
        selection_cursor.endEditBlock()
        self.current_editor.setTextCursor(selection_cursor)
        self.current_editor.setFocus()
        self.current_editor.document().setModified(True)

    def copy_current_table(self):
        selection_cursor = self.get_current_table_selection()
        if selection_cursor is None:
            return

        fragment = QTextDocumentFragment(selection_cursor)
        mime_data = QMimeData()
        mime_data.setHtml(fragment.toHtml())
        mime_data.setText(selection_cursor.selectedText())
        QApplication.clipboard().setMimeData(mime_data)
        self.clipboard_clear_timer.start(CLIPBOARD_CLEAR_TIME)
        QMessageBox.information(self, "Table", "Table copied. Paste it anywhere in the document.")

    def cut_current_table(self):
        selection_cursor = self.get_current_table_selection()
        if selection_cursor is None:
            return

        fragment = QTextDocumentFragment(selection_cursor)
        mime_data = QMimeData()
        mime_data.setHtml(fragment.toHtml())
        mime_data.setText(selection_cursor.selectedText())
        QApplication.clipboard().setMimeData(mime_data)
        selection_cursor.removeSelectedText()
        self.current_editor.setTextCursor(selection_cursor)
        self.current_editor.document().setModified(True)
        self.clipboard_clear_timer.start(CLIPBOARD_CLEAR_TIME)
        QMessageBox.information(self, "Table", "Table cut. Move the cursor and paste it wherever you want.")

    def resize_current_column(self):
        table, cell = self.get_current_table()
        if table is None:
            return

        width, ok = QInputDialog.getInt(self, "Resize Column", "Column width (px):", 140, 40, 800)
        if not ok:
            return

        table_format = table.format()
        constraints = list(table_format.columnWidthConstraints())
        while len(constraints) < table.columns():
            constraints.append(QTextLength(QTextLength.Type.FixedLength, 140))
        constraints[cell.column()] = QTextLength(QTextLength.Type.FixedLength, width)
        table_format.setColumnWidthConstraints(constraints)
        table.setFormat(table_format)
        self.current_editor.document().setModified(True)

    def resize_current_row_height(self):
        table, cell = self.get_current_table()
        if table is None:
            return

        height, ok = QInputDialog.getInt(self, "Resize Row", "Row height (px):", 28, 18, 300)
        if not ok:
            return

        for column in range(table.columns()):
            row_cell = table.cellAt(cell.row(), column)
            block_cursor = row_cell.firstCursorPosition()
            block_format = block_cursor.blockFormat()
            block_format.setLineHeight(height, QTextBlockFormat.LineHeightTypes.FixedHeight.value)
            block_cursor.setBlockFormat(block_format)
        self.current_editor.document().setModified(True)

    def resize_current_cell_padding(self):
        table, cell = self.get_current_table()
        if table is None:
            return

        padding, ok = QInputDialog.getInt(self, "Resize Cell", "Cell padding (px):", 6, 0, 40)
        if not ok:
            return

        cell_format = cell.format().toTableCellFormat()
        cell_format.setTopPadding(padding)
        cell_format.setBottomPadding(padding)
        cell_format.setLeftPadding(padding)
        cell_format.setRightPadding(padding)
        cell.setFormat(cell_format)
        self.current_editor.document().setModified(True)

    def merge_selected_table_cells(self):
        table, _ = self.get_current_table()
        if table is None:
            return
        cursor = self.current_editor.textCursor()
        if not cursor.hasSelection():
            QMessageBox.information(self, "Table", "Select adjacent table cells to merge.")
            return
        try:
            table.mergeCells(cursor)
            self.current_editor.document().setModified(True)
        except Exception as e:
            QMessageBox.critical(self, "Table", f"Could not merge cells: {e}")

    def split_current_table_cell(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        if cell.rowSpan() == 1 and cell.columnSpan() == 1:
            QMessageBox.information(self, "Table", "The current cell is not merged.")
            return
        table.splitCell(cell.row(), cell.column(), 1, 1)
        self.current_editor.document().setModified(True)

    def set_current_cell_alignment(self, alignment):
        table, cell = self.get_current_table()
        if table is None:
            return
        for row in range(cell.row(), cell.row() + cell.rowSpan()):
            for column in range(cell.column(), cell.column() + cell.columnSpan()):
                current_cell = table.cellAt(row, column)
                cursor = current_cell.firstCursorPosition()
                block_format = cursor.blockFormat()
                block_format.setAlignment(alignment)
                cursor.setBlockFormat(block_format)
        self.current_editor.document().setModified(True)

    def set_current_cell_background(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        color = QColorDialog.getColor(parent=self, title="Select Cell Background")
        if not color.isValid():
            return
        cell_format = cell.format().toTableCellFormat()
        cell_format.setBackground(color)
        cell.setFormat(cell_format)
        self.current_editor.document().setModified(True)

    def set_current_row_background(self):
        table, cell = self.get_current_table()
        if table is None:
            return
        color = QColorDialog.getColor(parent=self, title="Select Row Background")
        if not color.isValid():
            return
        for column in range(table.columns()):
            row_cell = table.cellAt(cell.row(), column)
            cell_format = row_cell.format().toTableCellFormat()
            cell_format.setBackground(color)
            row_cell.setFormat(cell_format)
        self.current_editor.document().setModified(True)

# Proper insert_link implementation
    def insert_link(self):
        editor = self.current_editor
        if not editor or editor.isReadOnly():
            return

        cursor = editor.textCursor()
        selected_text = cursor.selectedText().strip()

        link_text, ok = QInputDialog.getText(self, "Insert Link", "Link text:", text=selected_text)
        if not ok or not link_text:
            return

        url, ok = QInputDialog.getText(self, "Insert Link", "URL:", text="https://")
        if not ok or not url:
            return

        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        cursor.beginEditBlock()
        cursor.removeSelectedText()
        cursor.insertHtml(f'<a href="{url}">{link_text}</a>')
        cursor.movePosition(QTextCursor.MoveOperation.Right, QTextCursor.MoveMode.MoveAnchor, 1)
        editor.setTextCursor(cursor)

        fmt = QTextCharFormat()
        fmt.setForeground(QBrush(QColor("black")))
        fmt.setFontUnderline(False)
        fmt.setAnchor(False)

        cursor.setCharFormat(fmt)
        editor.setCurrentCharFormat(fmt)
        cursor.endEditBlock()

        editor.setFocus()
        editor.document().setModified(True)

    def clear_format(self):
        editor = self.current_editor
        if not editor:
            return
        try:
            cursor = editor.textCursor()

            # Select entire document or selection
            if not cursor.hasSelection():
                cursor.select(QTextCursor.SelectionType.Document)

            fmt = QTextCharFormat()
            fmt.setFontWeight(QFont.Weight.Normal)
            fmt.setFontItalic(False)
            fmt.setFontUnderline(False)
            fmt.setFontPointSize(DEFAULT_FONT_SIZE)
            fmt.setForeground(QBrush(QColor("black")))
            fmt.setAnchor(False)

            cursor.mergeCharFormat(fmt)
            editor.setTextCursor(cursor)
            editor.setCurrentCharFormat(fmt)

            # Remove bullet/number lists
            current_list = cursor.currentList()
            if current_list:
                block_format = QTextBlockFormat()
                cursor.setBlockFormat(block_format)

        except Exception as e:
            QMessageBox.critical(self, "Formatting Error", f"Failed to clear format: {e}")
            import traceback
            traceback.print_exc()



    # Core Editor Methods
    def on_tab_changed(self, index):
        if hasattr(self, 'font_toolbar'):
            self.font_toolbar.bind_editor(self.current_editor)
            self.table_toolbar.bind_editor(self.current_editor)
        if index != -1 and index < len(self.open_documents):
            current_doc = self.open_documents[index]
            editor = current_doc['editor']
            
            # Connections are established once when the editor is created.
            self.update_status()
        else:
            self.status.showMessage("No active tab")
            self.update_status()

    

    def _create_editor_instance(self):
        """
        Helper method to create and configure a new ClickableTextBrowser instance.
        This centralizes editor setup to reduce human error and ensure consistency.
        """
        editor = ClickableTextBrowser(self) # Use our custom class
        
        # Basic editor properties
        editor.setFont(QFont("Fira Code", DEFAULT_FONT_SIZE))
        editor.setAcceptRichText(True)
        editor.word_counter = DocumentWordCounter(editor.document())
        
        # Connect essential signals for status updates and idle timer.
        # These connections are crucial for the editor's functionality within the main window.
        editor.cursorPositionChanged.connect(self.update_status)
        editor.textChanged.connect(self.reset_idle_timer)
        editor.textChanged.connect(self.update_status)
        editor.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        editor.customContextMenuRequested.connect(
            lambda point, editor=editor: self.table_toolbar.show_context_menu(
                editor, editor.viewport().mapFrom(editor, point)
            )
        )
        
        return editor

    def add_new_tab(self, file_path=None, content="", content_is_html=False, protection_mode=None):
        """
        Adds a new tab to the QTabWidget, creating a new editor instance
        using the _create_editor_instance helper.
        
        Args:
            file_path (str, optional): The path to the file being opened.
                                       If None, the tab is "Untitled".
            content (str, optional): The initial content for the editor.
                                     Can be plain text or HTML.
        """
        # 1. Create the editor instance using the centralized helper method.
        #    This ensures all new editors are correctly configured with direct-click
        #    link support and hover cursor changes.
        editor = self._create_editor_instance()
        
        # 2. Add the editor and its associated file path to our internal list
        #    of open documents. This list helps manage multiple tabs.
        self.open_documents.append({'editor': editor, 'path': file_path, 'password': None,
                                    'protection_mode': protection_mode})
        
        # 3. Determine the title for the new tab. If a file_path is provided,
        #    use its base name; otherwise, default to "Untitled".
        tab_title = os.path.basename(file_path) if file_path else "Untitled"
        
        # 4. Add the newly created editor widget as a tab to the QTabWidget.
        #    Then, set this new tab as the currently active tab.
        tab_index = self.tabs.addTab(editor, tab_title)
        self.tabs.setCurrentIndex(tab_index)

        # 5. Set the initial content of the editor.
        #    Decrypted Erica documents are stored as HTML, but plain text content
        #    may also contain angle brackets and should not be treated as markup.
        if content_is_html:
            editor.setHtml(content)
            ensure_visible_table_borders(editor.document())
        else:
            editor.setPlainText(content)
            
        # 6. Mark the document as unmodified initially. This is important
        #    so the application doesn't prompt to save an empty or just-opened file.
        editor.document().setModified(False)

        # 7. Update the status bar to inform the user about the new tab.
        self.status.showMessage(f"Active: {tab_title}")
        self.update_session_metadata()

    def close_tab(self, index):
        if index < 0 or index >= len(self.open_documents):
            return
            
        editor = self.open_documents[index]['editor']
        
        # Prompt to save if modified
        if editor.document().isModified():
            reply = QMessageBox.question(
                self,
                "Save Changes?",
                f"Save changes to {self.tabs.tabText(index)}?",
                QMessageBox.StandardButton.Save | 
                QMessageBox.StandardButton.Discard | 
                QMessageBox.StandardButton.Cancel
            )
            
            if reply == QMessageBox.StandardButton.Cancel:
                return
            elif reply == QMessageBox.StandardButton.Save:
                self.silent_save(index)
                if editor.document().isModified():  # Save failed or cancelled
                    return

        # Remove tab
        self._disconnect_editor_signals(index)
        del self.open_documents[index]
        # currentChanged is synchronous: update the parallel document list first.
        self.tabs.removeTab(index)
        
        # Create new tab if none left
        if not self.tabs.count():
            self.add_new_tab()
        self.on_tab_changed(self.tabs.currentIndex())
        self.update_session_metadata()

    def prompt_password(self, title, show_strength=False):
        if show_strength:
            dialog = PasswordDialog(self, require_confirmation=True)
            dialog.setWindowTitle(title)
            return dialog.get_password()
        else:
            password, ok = QInputDialog.getText(
                self, title, "Enter password:", QLineEdit.EchoMode.Password
            )
            return password if ok else None

    def file_credential(self, title, path=None, show_strength=False, new_file=False, mode=None):
        if path and not new_file and os.path.exists(path) and os.path.getsize(path):
            destination_mode = "organization" if file_uses_organization(path) else "password"
            if mode in {"password", "organization"} and mode != destination_mode:
                raise ValueError("The file's protection mode changed on disk. Save As to a new filename instead.")
            mode = destination_mode
        else:
            mode = mode or self.encryption_mode
        if mode == "organization":
            return get_organization_tokens()
        return self.prompt_password(title, show_strength=show_strength)

    def set_encryption_mode(self, mode):
        try:
            if mode == "organization":
                get_organization_tokens()
            config = load_config()
            config["encryption_mode"] = mode
            save_config(config)
            self.encryption_mode = mode
            self.status.showMessage(
                "New files use Organization Token Mode." if mode == "organization"
                else "New files use Password Mode."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Encryption Mode", str(exc))
        self._refresh_mode_actions()

    def _refresh_mode_actions(self):
        self.password_mode_action.setChecked(self.encryption_mode == "password")
        self.organization_mode_action.setChecked(self.encryption_mode == "organization")
        if hasattr(self, 'mode_label'):
            self.mode_label.setText("New files: Organization" if self.encryption_mode == "organization"
                                    else "New files: Password")

    def configure_organization_tokens(self):
        if load_config().get("organization_tokens_protected"):
            reply = QMessageBox.question(
                self, "Replace Organization Tokens?",
                "Old files still require the original tokens. Back them up before replacing them. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        dialog = OrganizationTokenDialog(self)
        tokens = None
        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            tokens = dialog.tokens
            checks = tuple(field.text() for field in dialog.check_inputs)
            save_organization_tokens(tokens, checks)
            self.encryption_mode = "organization"
            self._refresh_mode_actions()
            self.status.showMessage("Organization tokens protected locally. New files use Organization Token Mode.")
        except Exception as exc:
            QMessageBox.critical(self, "Organization Setup", str(exc))
        finally:
            tokens = None
            dialog.clear_fields()
            dialog.deleteLater()

    def forget_organization_tokens(self):
        reply = QMessageBox.question(
            self, "Remove Local Organization Tokens?",
            "This removes this PC's saved tokens, not access on other PCs or copies of files. "
            "Open tabs and locally encrypted recovery snapshots are not erased. "
            "Existing files still need the original tokens. Continue only if you have a secure backup.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        try:
            remove_organization_tokens()
            self.encryption_mode = "password"
            self._refresh_mode_actions()
            self.status.showMessage("Local organization tokens removed; new files use Password Mode.")
        except Exception as exc:
            QMessageBox.critical(self, "Organization Setup", str(exc))

    def get_session_file_paths(self):
        return [doc['path'] for doc in self.open_documents if doc.get('path')]

    def update_session_metadata(self):
        save_last_session_files(self.get_session_file_paths())

    def refresh_recent_files_menu(self):
        if self.recent_files_menu is None:
            return
        self.recent_files_menu.clear()
        recent_files = get_recent_files()
        if not recent_files:
            empty_action = QAction("No Recent Files", self)
            empty_action.setEnabled(False)
            self.recent_files_menu.addAction(empty_action)
            return

        for path in recent_files:
            action = QAction(os.path.basename(path), self)
            action.setToolTip(path)
            action.triggered.connect(lambda _, p=path: self.open_file(p))
            self.recent_files_menu.addAction(action)

    def try_restore_last_session(self):
        session_files = get_last_session_files()
        if not session_files:
            QMessageBox.information(self, "Last Session", "No previous session files were found.")
            return

        opened_any = False
        for path in session_files:
            if os.path.exists(path):
                self.open_file(path)
                opened_any = True
        if opened_any:
            self.status.showMessage("Last session reopened.")

    def build_recovery_payload(self):
        documents = []
        for doc in self.open_documents:
            editor = doc['editor']
            if editor.document().isEmpty() and not doc.get('path'):
                continue
            if not editor.document().isModified() and doc.get('path'):
                continue
            documents.append({
                "path": doc.get('path'),
                "html": editor.toHtml(),
                "protection_mode": doc.get('protection_mode') or self.encryption_mode,
            })
        return {"documents": documents}

    def _finish_recovery_job(self, wait=False):
        worker = self._recovery_worker
        if worker is None:
            return True
        if wait:
            worker.wait()
        elif worker.isRunning():
            return False
        if worker.succeeded and not worker.cancelled.is_set():
            self._recovery_saved_digest = self._recovery_worker_digest
            self._recovery_saved_signature = self._recovery_worker_signature
        self._recovery_worker = None
        self._recovery_worker_digest = None
        self._recovery_worker_signature = None
        return True

    def _recovery_signature(self):
        signature = []
        for doc in self.open_documents:
            editor = doc['editor']
            document = editor.document()
            if document.property("recoveryChangeEpoch") is None:
                document.setProperty("recoveryChangeEpoch", 0)
                # Unlike undo revisions this epoch cannot be reused by an edit
                # made on a new undo branch. Only GUI-thread signals update it.
                document.contentsChanged.connect(
                    lambda document=document: document.setProperty(
                        "recoveryChangeEpoch", document.property("recoveryChangeEpoch") + 1
                    )
                )
            if document.isEmpty() and not doc.get('path'):
                continue
            if not document.isModified() and doc.get('path'):
                continue
            signature.append((editor, document, doc.get('path'), doc.get('protection_mode') or self.encryption_mode, document.revision(),
                              document.isModified(), document.property("recoveryChangeEpoch")))
        return tuple(signature)

    def _recovery_snapshot_data(self):
        if self.is_restoring_recovery or not self.open_documents:
            return
        signature = self._recovery_signature()
        if signature == self._recovery_saved_signature and os.path.exists(RECOVERY_FILE):
            return
        payload = self.build_recovery_payload()
        if not payload["documents"]:
            return
        snapshot = json.dumps(payload).encode("utf-8")
        digest = sha256_native(snapshot)
        if digest == self._recovery_saved_digest and os.path.exists(RECOVERY_FILE):
            self._recovery_saved_signature = signature
            return
        return snapshot, digest, signature

    def queue_recovery_snapshot(self):
        """Timer seam: capture widgets here, encrypt and commit on a Qt worker."""
        if self._recovery_closing or not self._finish_recovery_job():
            return
        try:
            data = self._recovery_snapshot_data()
            if data is None:
                return
            snapshot, digest, signature = data
            worker = RecoverySaveWorker(
                snapshot, get_recovery_key(), CONFIG_PATH, RECOVERY_FILE,
                self._recovery_commit_lock
            )
            self._recovery_worker = worker
            self._recovery_worker_digest = digest
            self._recovery_worker_signature = signature
            worker.start()
        except Exception:
            self._recovery_worker = None
            self._recovery_worker_digest = None
            self._recovery_worker_signature = None
            pass

    def autosave_recovery_snapshot(self):
        """Explicit callers and close retain the immediate, synchronous API."""
        self._finish_recovery_job(wait=True)
        try:
            data = self._recovery_snapshot_data()
            if data is None:
                return
            snapshot, digest, signature = data
            worker = RecoverySaveWorker(
                snapshot, get_recovery_key(), CONFIG_PATH, RECOVERY_FILE,
                self._recovery_commit_lock
            )
            worker.run()
            if worker.succeeded:
                self._recovery_saved_digest = digest
                self._recovery_saved_signature = signature
        except Exception:
            pass

    def clear_recovery_snapshot(self):
        if self._recovery_worker is not None:
            self._recovery_worker.cancelled.set()
        self._recovery_saved_digest = None
        self._recovery_saved_signature = None
        with self._recovery_commit_lock:
            if os.path.exists(RECOVERY_FILE):
                try:
                    os.remove(RECOVERY_FILE)
                except OSError:
                    pass

    def try_restore_recovery_snapshot(self):
        if not os.path.exists(RECOVERY_FILE):
            return

        try:
            with open(RECOVERY_FILE, 'rb') as recovery_file:
                encrypted = recovery_file.read()
            payload = json.loads(
                decrypt_bytes(encrypted, get_recovery_key()).decode("utf-8")
            )
        except Exception:
            return

        if not payload.get("documents"):
            return

        reply = QMessageBox.question(
            self,
            "Recovery Available",
            "An encrypted recovery snapshot was found. Restore your unsaved work?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply != QMessageBox.StandardButton.Yes:
            self.clear_recovery_snapshot()
            return

        self.is_restoring_recovery = True
        while self.tabs.count():
            self.tabs.removeTab(0)
        self.open_documents.clear()

        for doc in payload["documents"]:
            self.add_new_tab(file_path=doc.get("path"), content=doc.get("html", ""), content_is_html=True,
                             protection_mode=doc.get("protection_mode"))
            self.current_editor.document().setModified(True)
        self.clear_recovery_snapshot()
        self.is_restoring_recovery = False
        self.autosave_recovery_snapshot()
        self.status.showMessage("Recovered unsaved workspace.")

    def closeEvent(self, event):
        if self._file_task_running:
            event.ignore()
            return
        self._recovery_closing = True
        self.recovery_timer.stop()
        self._finish_recovery_job(wait=True)
        if self.build_recovery_payload()["documents"]:
            self.autosave_recovery_snapshot()
        else:
            self.clear_recovery_snapshot()
        self.update_session_metadata()
        event.accept()

    def _run_file_task(self, task):
        if self._file_task_running:
            raise RuntimeError("A file operation is already in progress.")
        self._file_task_running = True
        self.timeout_timer.stop()
        try:
            return run_background_task(self, task)
        finally:
            self._file_task_running = False
            self.reset_idle_timer()

    def silent_save(self, index):
        editor = self.open_documents[index]['editor']
        file_path = self.open_documents[index]['path']
        
        if not file_path:
            file_path, _ = QFileDialog.getSaveFileName(
                self,
                "Save As Encrypted",
                "",
                SAVE_DOCUMENT_FILTER
            )
            if not file_path:
                return False
            file_path = ensure_document_extension(file_path)
            
        # Never retain the password in per-document state, including tab-close saves.
        self.open_documents[index]['password'] = None
        try:
            password = self.file_credential("Encrypt File", file_path, show_strength=True,
                                            mode=self.open_documents[index].get('protection_mode'))
            if not password:
                return False
            html = editor.toHtml()
            self._run_file_task(lambda: write_encrypted_document(file_path, html, password))
            self.open_documents[index]['protection_mode'] = (
                'organization' if isinstance(password, tuple) else 'password'
            )
            password = None
            editor.document().setModified(False)
            self.open_documents[index]['path'] = file_path
            self.tabs.setTabText(index, os.path.basename(file_path))
            save_recent_file(file_path)
            self.refresh_recent_files_menu()
            self.update_session_metadata()
            return True
        except Exception as e:
            password = None
            QMessageBox.critical(self, "Error", f"Save failed: {e}")
            return False
        finally:
            password = None

    def _disconnect_editor_signals(self, index):
        editor = self.open_documents[index]['editor']
        try:
            editor.cursorPositionChanged.disconnect()
            editor.textChanged.disconnect()
        except TypeError:
            pass

    def encrypt_image_file(self):
        image_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Image to Encrypt",
            "",
            "Images (*.png *.jpg *.jpeg *.bmp *.gif *.webp *.tif *.tiff)"
        )
        if not image_path:
            return

        default_name = os.path.splitext(os.path.basename(image_path))[0] + ".eimg"
        encrypted_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Encrypted Image",
            default_name,
            "Erica Encrypted Image (*.eimg)"
        )
        if not encrypted_path:
            return

        try:
            password = self.file_credential("Encrypt Image", show_strength=True, new_file=True)
            if not password:
                return
            self._run_file_task(lambda: write_encrypted_image(image_path, encrypted_path, password))
            password = None
            self.status.showMessage(f"Encrypted image: {os.path.basename(encrypted_path)}")
            QMessageBox.information(self, "Image Encrypted",
                                    "Encrypted copy created successfully. The original plaintext image was not removed.")
        except Exception as e:
            password = None
            QMessageBox.critical(self, "Error", f"Image encryption failed: {e}")
        finally:
            password = None

    def decrypt_image_file(self):
        encrypted_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Encrypted Image",
            "",
            "Erica Encrypted Image (*.eimg)"
        )
        if not encrypted_path:
            return

        try:
            password = self.file_credential("Decrypt Image", encrypted_path)
            if not password:
                return
            original_extension, image_bytes = self._run_file_task(
                lambda: read_encrypted_image(encrypted_path, password))
            password = None
            default_name = os.path.splitext(os.path.basename(encrypted_path))[0] + original_extension
            output_path, _ = QFileDialog.getSaveFileName(
                self,
                "Save Decrypted Image",
                default_name,
                f"Image Files (*{original_extension});;All Files (*)"
            )
            if not output_path:
                return

            self._run_file_task(lambda: atomic_write(output_path, image_bytes))

            self.status.showMessage(f"Decrypted image: {os.path.basename(output_path)}")
            QMessageBox.information(self, "Image Decrypted", "Image decrypted successfully.")
        except IntegrityError:
            password = None
            QMessageBox.critical(self, "Integrity Error", "Encrypted image is tampered with or corrupted.")
        except Exception as e:
            password = None
            QMessageBox.critical(self, "Error", f"Image decryption failed: {e}")
        finally:
            password = None

    # File Operations
    def open_file(self, path=None):
        if not path:
            path, _ = QFileDialog.getOpenFileName(
                self,
                "Open Encrypted File", 
                "", 
                OPEN_DOCUMENT_FILTER
            )
            if not path:
                return

        # Check if already open
        for i, doc in enumerate(self.open_documents):
            if doc['path'] == path:
                self.tabs.setCurrentIndex(i)
                QMessageBox.information(
                    self,
                    "File Already Open",
                    f"'{os.path.basename(path)}' is already open."
                )
                return

        try:
            password = self.file_credential("Decrypt File", path)
            if not password:
                return
            protection_mode = 'organization' if isinstance(password, tuple) else 'password'
            text = self._run_file_task(lambda: read_encrypted_document(path, password))
            password = None
            
            # Use current tab if empty, otherwise new tab
            if (self.current_editor and not self.current_file_path 
                    and not self.current_editor.toPlainText()):
                self.current_editor.setHtml(text)
                ensure_visible_table_borders(self.current_editor.document())
                self.set_current_file_path(path)
                self.open_documents[self.tabs.currentIndex()]['protection_mode'] = protection_mode
                self.current_editor.document().setModified(False)
                self.status.showMessage(f"Opened: {os.path.basename(path)}")
            else:
                self.add_new_tab(file_path=path, content=text, content_is_html=True,
                                 protection_mode=protection_mode)
                self.status.showMessage(f"Opened: {os.path.basename(path)}")
            save_recent_file(path)
            self.refresh_recent_files_menu()
            self.update_session_metadata()
                
        except IntegrityError:
            password = None
            QMessageBox.critical(self, "Integrity Error", 
                "File appears tampered with or corrupted.")
        except Exception as e:
            password = None
            QMessageBox.critical(self, "Error", f"Decryption failed: {e}")
        finally:
            password = None

    def save_file(self):
        if not self.current_editor:
            QMessageBox.warning(self, "No Editor", "No active editor to save.")
            return

        if self.current_file_path:
            try:
                password = self.file_credential(
                    "Enter Password" if os.path.getsize(self.current_file_path) >= 80 else "Set Password",
                    self.current_file_path, show_strength=os.path.getsize(self.current_file_path) < 80,
                    mode=self.open_documents[self.tabs.currentIndex()].get('protection_mode'),
                )

                if not password:
                    return
                    
                html = self.current_editor.toHtml()
                path = self.current_file_path
                self._run_file_task(lambda: write_encrypted_document(path, html, password))
                self.open_documents[self.tabs.currentIndex()]['protection_mode'] = (
                    'organization' if isinstance(password, tuple) else 'password'
                )
                password = None
                self.current_editor.document().setModified(False)
                save_recent_file(self.current_file_path)
                self.refresh_recent_files_menu()
                self.update_session_metadata()
                msg = f"Saved: {os.path.basename(self.current_file_path)}"
                self.status.showMessage(msg)
                
                # Prompt to clear editor
                reply = QMessageBox.question(
                    self,
                    "Clear Editor?",
                    "File saved. Clear editor content?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if reply == QMessageBox.StandardButton.Yes:
                    self.secure_clear_editor()
                    
            except Exception as e:
                password = None
                QMessageBox.critical(self, "Error", f"Save failed: {e}")
            finally:
                password = None
        else:
            self.save_as_file()

    def save_as_file(self):
        if not self.current_editor:
            QMessageBox.warning(self, "No Editor", "No active editor to save.")
            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save As Encrypted",
            "",
            SAVE_DOCUMENT_FILTER
        )
        if not path:
            return
        path = ensure_document_extension(path)
            
        try:
            password = self.file_credential("Encrypt File", show_strength=True, new_file=True)
            if not password:
                return
            html = self.current_editor.toHtml()
            self._run_file_task(lambda: write_encrypted_document(path, html, password))
            self.open_documents[self.tabs.currentIndex()]['protection_mode'] = (
                'organization' if isinstance(password, tuple) else 'password'
            )
            password = None
            self.set_current_file_path(path)
            self.current_editor.document().setModified(False)
            save_recent_file(path)
            self.refresh_recent_files_menu()
            self.update_session_metadata()
            msg = f"Saved As: {os.path.basename(path)}"
            self.status.showMessage(msg)
            
            # Prompt to clear editor
            reply = QMessageBox.question(
                self,
                "Clear Editor?",
                "File saved. Clear editor content?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.Yes:
                self.secure_clear_editor()
                
        except Exception as e:
            password = None
            QMessageBox.critical(self, "Error", f"Save As failed: {e}")
        finally:
            password = None

    def new_file(self):
        self.add_new_tab()
        self.status.showMessage("New file started")

    # Clipboard Management
    def secure_copy(self):
        if not self.current_editor:
            return

        
        cursor = self.current_editor.textCursor()
        if cursor.hasSelection():
            selection = QTextDocumentFragment(cursor)
            mime_data = QMimeData()
            mime_data.setHtml(selection.toHtml())
            mime_data.setText(cursor.selectedText())
            QApplication.clipboard().setMimeData(mime_data)
            self.clipboard_clear_timer.start(CLIPBOARD_CLEAR_TIME)
            QMessageBox.information(
                self,
                "Clipboard",
                "Copied. Will auto-clear in 5 mins."
            )

    def clear_clipboard(self):
        QApplication.clipboard().clear()
        QMessageBox.information(self, "Clipboard", "Clipboard cleared.")

    def secure_clear_editor(self):
        if not self.current_editor:
            return
            
        self.current_editor.setPlainText("0" * len(self.current_editor.toPlainText()))
        QTimer.singleShot(100, self.current_editor.clear)
        self.set_current_file_path(None)
        self.set_current_password(None)
        self.open_documents[self.tabs.currentIndex()]['protection_mode'] = None
        self.current_editor.document().setModified(False)
        self.tabs.setCurrentIndex(self.tabs.currentIndex())  # Refresh tab
        QMessageBox.information(self, "Clear Editor", "Editor contents cleared from the current session.")
        
    def wheelEvent(self, event):
        if event.modifiers() == Qt.KeyboardModifier.ControlModifier:
            delta = event.angleDelta().y()
            if delta > 0:
                self.zoom_in()
            else:
                self.zoom_out()
        else:
            super().wheelEvent(event)

    # Status Bar
    def update_status(self):
        if not self.current_editor:
            self.status.showMessage("No active editor.")
            return
            
        cursor = self.current_editor.textCursor()
        line = cursor.blockNumber() + 1
        col = cursor.positionInBlock() + 1
        words = self.current_editor.word_counter.total
        self.status.showMessage(f"Ln {line}, Col {col} | Words: {words}")

    # Timer Functions
    def set_idle_timeout(self, seconds):
        self.timeout_seconds = seconds
        self.reset_idle_timer()
        msg = f"Auto-lock set to {seconds // 60} min."
        QMessageBox.information(self, "Timer", msg)

    def reset_idle_timer(self):
        if self.timeout_shutdown_in_progress:
            return
        self.remaining_time = self.timeout_seconds
        self.timeout_timer.start(1000)

    def handle_timeout_tick(self):
        if self.timeout_shutdown_in_progress:
            return

        self.remaining_time -= 1
        mins = self.remaining_time // 60
        secs = self.remaining_time % 60
        self.time_label.setText(f"⏱ Lock in: {mins}:{secs:02d}")
        
        if self.remaining_time <= 0:
            self.timeout_shutdown_in_progress = True
            self.timeout_timer.stop()
            QMessageBox.warning(self, "Auto Lock", "Timer exceeded. Erica will now close.")
            QApplication.instance().quit()

    # View Actions
    def zoom_in(self):
        if self.current_editor:
            self.current_editor.zoomIn()

    def zoom_out(self):
        if self.current_editor:
            self.current_editor.zoomOut()

    def reset_zoom(self):
        if self.current_editor:
            self.current_editor.setFont(QFont("Fira Code", DEFAULT_FONT_SIZE))

    # Theme Management
    def toggle_theme(self):
        current = load_theme()
        new_theme = 'dark' if current == 'light' else 'light'
        save_theme(new_theme)
        self.set_theme(new_theme)

    def set_theme(self, mode):
        self.setProperty("ericaTheme", mode)
        close_icon_path = resource_path("closebutton.png").replace("\\", "/")
        dark_theme = f"""
            QMainWindow {{
                background-color: #1e1e1e;
                color: #ffffff;
            }}
            QTextBrowser {{
                background-color: #252526;
                color: #d4d4d4;
                border: 1px solid #444;
            }}
            QMenuBar, QStatusBar {{
                background-color: #2d2d30;
                color: #ccc;
            }}
            QMenuBar::item {{
                background: transparent;
                color: #ccc;
                padding: 6px 12px;
                margin: 2px 4px;
                border-radius: 4px;
            }}
            QMenuBar::item:selected {{
                background-color: #3a3a3d;
            }}
            QMenuBar::item:pressed {{
                background-color: #444;
            }}
            QMenu {{
                background-color: #2d2d30;
                color: #ccc;
                border: 1px solid #444;
                padding: 6px;
            }}
            QMenu::item {{
                padding: 8px 28px 8px 12px;
                margin: 2px 4px;
                border-radius: 4px;
            }}
            QMenu::item:selected {{
                background-color: #444;
                color: #ffffff;
            }}
            QMenu::separator {{
                height: 1px;
                background: #555;
                margin: 6px 8px;
            }}
            QTabWidget::pane {{
                border: 1px solid #444;
                background-color: #1e1e1e;
            }}
            QTabBar::tab {{
                background: #2d2d30;
                color: #ccc;
                border: 1px solid #444;
                border-bottom-color: #2d2d30;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                padding: 5px 10px;
            }}
            QTabBar::tab:selected {{
                background: #252526;
                border-bottom-color: #252526;
            }}
            QTabBar::tab:hover {{
                background: #3a3a3d;
            }}
            QTabBar::close-button {{ image: url({close_icon_path}); }}
            QTabBar::close-button:hover {{
                background: #555;
            }}
        """
        
        light_theme = """
            QMainWindow {
                background-color: #f0f0f0;
                color: #333333;
            }
            QTextBrowser {
                background-color: #ffffff;
                color: #000000;
                border: 1px solid #ccc;
            }
            QMenuBar, QStatusBar {
                background-color: #e0e0e0;
                color: #333;
            }
            QMenuBar::item {
                background: transparent;
                color: #333;
                padding: 6px 12px;
                margin: 2px 4px;
                border-radius: 4px;
            }
            QMenuBar::item:selected {
                background-color: #ddd;
            }
            QMenuBar::item:pressed {
                background-color: #d0d0d0;
            }
            QMenu {
                background-color: #ffffff;
                color: #333;
                border: 1px solid #ccc;
                padding: 6px;
            }
            QMenu::item {
                padding: 8px 28px 8px 12px;
                margin: 2px 4px;
                border-radius: 4px;
            }
            QMenu::item:selected {
                background-color: #ddd;
                color: #000;
            }
            QMenu::separator {
                height: 1px;
                background: #ccc;
                margin: 6px 8px;
            }
            QTabWidget::pane {
                border: 1px solid #ccc;
                background-color: #f0f0f0;
            }
            QTabBar::tab {
                background: #e0e0e0;
                color: #333;
                border: 1px solid #ccc;
                border-bottom-color: #e0e0e0;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                padding: 5px 10px;
            }
            QTabBar::tab:selected {
                background: #ffffff;
                border-bottom-color: #ffffff;
            }
            QTabBar::tab:hover {
                background: #f5f5f5;
            }
        """
        
        toolbar_background, toolbar_text, toolbar_border, toolbar_hover = (
            ('#2d2d30', '#eeeeee', '#555555', '#45454a') if mode == 'dark'
            else ('#f5f6f8', '#202124', '#c8ccd0', '#dce8f5')
        )
        toolbar_style = """
            QToolBar { background: %s; color: %s; border: 0;
                       border-bottom: 1px solid %s; spacing: 4px; padding: 4px; }
            QToolBar QToolButton { color: %s; padding: 5px; border-radius: 3px; }
            QToolBar QToolButton:hover, QToolBar QToolButton:checked { background: %s; }
            QToolBar QToolButton:disabled { color: #888888; }
            QToolBar QLabel { color: %s; padding: 0 4px; }
            QToolBar QComboBox, QToolBar QDoubleSpinBox { background: %s; color: %s;
                       border: 1px solid %s; border-radius: 3px; padding: 3px; }
            QToolBar QComboBox QAbstractItemView { background: %s; color: %s; }
        """ % (toolbar_background, toolbar_text, toolbar_border, toolbar_text,
               toolbar_hover, toolbar_text, toolbar_background, toolbar_text,
               toolbar_border, toolbar_background, toolbar_text)
        self.setStyleSheet((dark_theme if mode == 'dark' else light_theme) + toolbar_style)

    # File Permissions
    def make_file_writable(self):
        if not self.current_file_path:
            QMessageBox.information(self, "No File", "No file to unlock.")
            return
            
        confirm = QMessageBox.question(
            self,
            "Unlock File",
            "Remove read-only protection?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if confirm == QMessageBox.StandardButton.Yes:
            try:
                os.chmod(self.current_file_path, 0o666)
                QMessageBox.information(self, "Unlocked", "File is now writable.")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Could not unlock: {e}")

    def lock_file(self):
        if not self.current_file_path:
            QMessageBox.information(self, "No File", "No file to lock.")
            return
            
        confirm = QMessageBox.question(
            self,
            "Lock File",
            "Make file read-only?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if confirm == QMessageBox.StandardButton.Yes:
            try:
                os.chmod(self.current_file_path, 0o444)
                QMessageBox.information(self, "Locked", "File is now read-only.")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Could not lock: {e}")

    # Menu Initialization
    def init_menu(self):
        menubar = self.menuBar()
        menubar.setNativeMenuBar(False)

        security_menu = menubar.addMenu("Security")
        mode_menu = security_menu.addMenu("Mode for New Files")
        self.mode_group = QActionGroup(self)
        self.mode_group.setExclusive(True)
        self.password_mode_action = QAction("Password Mode", self, checkable=True)
        self.organization_mode_action = QAction("Organization Token Mode", self, checkable=True)
        for action, mode in ((self.password_mode_action, "password"),
                             (self.organization_mode_action, "organization")):
            self.mode_group.addAction(action)
            mode_menu.addAction(action)
            action.triggered.connect(lambda checked, mode=mode: self.set_encryption_mode(mode))
        self._refresh_mode_actions()
        configure_action = security_menu.addAction("Configure Organization Tokens...")
        configure_action.triggered.connect(self.configure_organization_tokens)
        forget_action = security_menu.addAction("Remove Local Organization Tokens...")
        forget_action.triggered.connect(self.forget_organization_tokens)

        # File Menu
        file_menu = menubar.addMenu("File")
        menubar.insertMenu(security_menu.menuAction(), file_menu)

        new_action = QAction("New", self)
        new_action.setShortcut("Ctrl+N")
        new_action.triggered.connect(self.new_file)
        file_menu.addAction(new_action)

        open_action = QAction("Open Encrypted", self)
        open_action.setShortcut("Ctrl+O")
        open_action.triggered.connect(self.open_file)
        file_menu.addAction(open_action)

        reopen_session_action = QAction("Reopen Last Session", self)
        reopen_session_action.triggered.connect(self.try_restore_last_session)
        file_menu.addAction(reopen_session_action)

        self.recent_files_menu = file_menu.addMenu("Recent Files")

        save_action = QAction("Save Encrypted", self)
        save_action.setShortcut("Ctrl+S")
        save_action.triggered.connect(self.save_file)
        file_menu.addAction(save_action)

        save_as_action = QAction("Save As Encrypted", self)
        save_as_action.setShortcut("Ctrl+Shift+S")
        save_as_action.triggered.connect(self.save_as_file)
        file_menu.addAction(save_as_action)

        file_menu.addSeparator()

        encrypt_image_action = QAction("Encrypt Image", self)
        encrypt_image_action.triggered.connect(self.encrypt_image_file)
        file_menu.addAction(encrypt_image_action)

        decrypt_image_action = QAction("Decrypt Image", self)
        decrypt_image_action.triggered.connect(self.decrypt_image_file)
        file_menu.addAction(decrypt_image_action)

        file_menu.addSeparator()

        unlock_action = QAction("Unlock File", self)
        unlock_action.triggered.connect(self.make_file_writable)
        file_menu.addAction(unlock_action)

        lock_action = QAction("Lock File", self)
        lock_action.triggered.connect(self.lock_file)
        file_menu.addAction(lock_action)

        file_menu.addSeparator()

        exit_action = QAction("Exit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # Edit Menu
        edit_menu = menubar.addMenu("Edit")

        undo_action = QAction("Undo", self)
        undo_action.setShortcut("Ctrl+Z")
        undo_action.triggered.connect(lambda: self.current_editor.undo() if self.current_editor else None)
        edit_menu.addAction(undo_action)

        redo_action = QAction("Redo", self)
        redo_action.setShortcut("Ctrl+Y")
        redo_action.triggered.connect(lambda: self.current_editor.redo() if self.current_editor else None)
        edit_menu.addAction(redo_action)

        edit_menu.addSeparator()

        cut_action = QAction("Cut", self)
        cut_action.setShortcut("Ctrl+X")
        cut_action.triggered.connect(lambda: self.current_editor.cut() if self.current_editor else None)
        edit_menu.addAction(cut_action)

        copy_action = QAction("Copy", self)
        copy_action.setShortcut("Ctrl+C")
        copy_action.triggered.connect(self.secure_copy)
        edit_menu.addAction(copy_action)

        paste_action = QAction("Paste", self)
        paste_action.setShortcut("Ctrl+V")
        paste_action.triggered.connect(lambda: self.current_editor.paste() if self.current_editor else None)
        edit_menu.addAction(paste_action)

        select_all_action = QAction("Select All", self)
        select_all_action.setShortcut("Ctrl+A")
        select_all_action.triggered.connect(lambda: self.current_editor.selectAll() if self.current_editor else None)
        edit_menu.addAction(select_all_action)

        edit_menu.addSeparator()

        secure_clear_action = QAction("Clear Editor Contents", self)
        secure_clear_action.triggered.connect(self.secure_clear_editor)
        edit_menu.addAction(secure_clear_action)

        # Format Menu
        format_menu = menubar.addMenu("Format")

        # Font Controls
        font_menu = format_menu.addMenu("Font")

        bold_action = QAction("Bold", self)
        bold_action.setShortcut("Ctrl+B")
        bold_action.triggered.connect(self.apply_bold)
        font_menu.addAction(bold_action)

        italic_action = QAction("Italic", self)
        italic_action.setShortcut("Ctrl+I")
        italic_action.triggered.connect(self.apply_italic)
        font_menu.addAction(italic_action)

        underline_action = QAction("Underline", self)
        underline_action.setShortcut("Ctrl+U")
        underline_action.triggered.connect(lambda: self.font_toolbar.toggle_underline())
        font_menu.addAction(underline_action)

        font_menu.addSeparator()

        inc_size_action = QAction("Increase Size", self)
        inc_size_action.setShortcut("Ctrl++")
        inc_size_action.triggered.connect(self.increase_font_size)
        font_menu.addAction(inc_size_action)

        dec_size_action = QAction("Decrease Size", self)
        dec_size_action.setShortcut("Ctrl+-")
        dec_size_action.triggered.connect(self.decrease_font_size)
        font_menu.addAction(dec_size_action)

        reset_size_action = QAction("Reset Size", self)
        reset_size_action.setShortcut("Ctrl+0")
        reset_size_action.triggered.connect(self.reset_zoom)
        font_menu.addAction(reset_size_action)

        # Lists
        format_menu.addSeparator()

        bullet_list_action = QAction("Bulleted List", self)
        bullet_list_action.triggered.connect(self.apply_bullet_list)
        format_menu.addAction(bullet_list_action)

        numbered_list_action = QAction("Numbered List", self)
        numbered_list_action.triggered.connect(self.apply_numbered_list)
        format_menu.addAction(numbered_list_action)

        table_menu = format_menu.addMenu("Tables")

        table_action = QAction("Insert Table", self)
        table_action.triggered.connect(lambda: self.table_toolbar.insert_table_dialog())
        table_menu.addAction(table_action)

        delete_table_action = QAction("Delete Current Table", self)
        delete_table_action.triggered.connect(self.delete_current_table)
        table_menu.addAction(delete_table_action)

        table_menu.addSeparator()

        copy_table_action = QAction("Copy Current Table", self)
        copy_table_action.triggered.connect(self.copy_current_table)
        table_menu.addAction(copy_table_action)

        cut_table_action = QAction("Cut Current Table", self)
        cut_table_action.triggered.connect(self.cut_current_table)
        table_menu.addAction(cut_table_action)

        table_menu.addSeparator()

        insert_row_above_action = QAction("Insert Row Above", self)
        insert_row_above_action.triggered.connect(self.insert_table_row_above)
        table_menu.addAction(insert_row_above_action)

        insert_row_below_action = QAction("Insert Row Below", self)
        insert_row_below_action.triggered.connect(self.insert_table_row_below)
        table_menu.addAction(insert_row_below_action)

        delete_row_action = QAction("Delete Current Row", self)
        delete_row_action.triggered.connect(self.delete_table_row)
        table_menu.addAction(delete_row_action)

        table_menu.addSeparator()

        insert_column_left_action = QAction("Insert Column Left", self)
        insert_column_left_action.triggered.connect(self.insert_table_column_left)
        table_menu.addAction(insert_column_left_action)

        insert_column_right_action = QAction("Insert Column Right", self)
        insert_column_right_action.triggered.connect(self.insert_table_column_right)
        table_menu.addAction(insert_column_right_action)

        delete_column_action = QAction("Delete Current Column", self)
        delete_column_action.triggered.connect(self.delete_table_column)
        table_menu.addAction(delete_column_action)

        table_menu.addSeparator()

        merge_cells_action = QAction("Merge Selected Cells", self)
        merge_cells_action.triggered.connect(self.merge_selected_table_cells)
        table_menu.addAction(merge_cells_action)

        split_cell_action = QAction("Split Current Cell", self)
        split_cell_action.triggered.connect(self.split_current_table_cell)
        table_menu.addAction(split_cell_action)

        alignment_menu = table_menu.addMenu("Align Current Cell")

        align_left_action = QAction("Align Left", self)
        align_left_action.triggered.connect(lambda: self.set_current_cell_alignment(Qt.AlignmentFlag.AlignLeft))
        alignment_menu.addAction(align_left_action)

        align_center_action = QAction("Align Center", self)
        align_center_action.triggered.connect(lambda: self.set_current_cell_alignment(Qt.AlignmentFlag.AlignCenter))
        alignment_menu.addAction(align_center_action)

        align_right_action = QAction("Align Right", self)
        align_right_action.triggered.connect(lambda: self.set_current_cell_alignment(Qt.AlignmentFlag.AlignRight))
        alignment_menu.addAction(align_right_action)

        table_menu.addSeparator()

        resize_column_action = QAction("Resize Current Column", self)
        resize_column_action.triggered.connect(self.resize_current_column)
        table_menu.addAction(resize_column_action)

        resize_row_action = QAction("Resize Current Row", self)
        resize_row_action.triggered.connect(self.resize_current_row_height)
        table_menu.addAction(resize_row_action)

        resize_cell_action = QAction("Resize Current Cell", self)
        resize_cell_action.triggered.connect(self.resize_current_cell_padding)
        table_menu.addAction(resize_cell_action)

        table_menu.addSeparator()

        cell_background_action = QAction("Set Current Cell Background", self)
        cell_background_action.triggered.connect(self.set_current_cell_background)
        table_menu.addAction(cell_background_action)

        row_background_action = QAction("Set Current Row Background", self)
        row_background_action.triggered.connect(self.set_current_row_background)
        table_menu.addAction(row_background_action)

        # Links
        format_menu.addSeparator()

        insert_link_action = QAction("Insert Link", self)
        insert_link_action.triggered.connect(self.insert_link)
        format_menu.addAction(insert_link_action)

        # Clear Format
        format_menu.addSeparator()

        clear_format_action = QAction("Clear Formatting", self)
        clear_format_action.triggered.connect(self.clear_format)
        format_menu.addAction(clear_format_action)

        # View Menu
        view_menu = menubar.addMenu("View")

        zoom_in_action = QAction("Zoom In", self)
        zoom_in_action.triggered.connect(self.zoom_in)
        view_menu.addAction(zoom_in_action)

        zoom_out_action = QAction("Zoom Out", self)
        zoom_out_action.triggered.connect(self.zoom_out)
        view_menu.addAction(zoom_out_action)

        reset_zoom_action = QAction("Reset Zoom", self)
        reset_zoom_action.triggered.connect(self.reset_zoom)
        view_menu.addAction(reset_zoom_action)

        view_menu.addSeparator()

        theme_action = QAction("Toggle Dark Mode", self)
        theme_action.triggered.connect(self.toggle_theme)
        view_menu.addAction(theme_action)

        # Timer Menu
        timer_menu = menubar.addMenu("Timer")
        
        durations = [
            ("15 Minutes", 900),
            ("30 Minutes", 1800),
            ("60 Minutes", 3600),
            ("120 Minutes", 7200)
        ]
        
        for label, seconds in durations:
            action = QAction(label, self)
            action.triggered.connect(lambda _, s=seconds: self.set_idle_timeout(s))
            timer_menu.addAction(action)

        # Help Menu
        help_menu = menubar.addMenu("Help")
        
        about_action = QAction("About Erica", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
        

    def init_status(self):
        self.status = QStatusBar()
        self.setStatusBar(self.status)

        self.mode_label = QLabel()
        self.mode_label.setToolTip("Existing files keep their protection mode. Use Save As to a new filename to convert.")
        self.status.addPermanentWidget(self.mode_label)
        self._refresh_mode_actions()
        
        self.time_label = QLabel()
        self.status.addPermanentWidget(self.time_label)
        
        self.update_status()

    def show_about(self):
        QMessageBox.information(
            self,
            "About Erica",
            f"Erica Secure Text Editor v{APP_VERSION}\n"
            "––––––––––––––––––––––––––––––––––––––––––––––––––––––\n"
            "This application was proudly developed by Min Thuta Saw Naing (Eric),\n"
            "a Network Security Engineer from Myanmar.\n\n"
            "Erica empowers users with local-only, secure text encryption — designed\n"
            "to be simple, elegant, and professionally hardened.\n\n"
            f"🔐 Key Features in v{APP_VERSION}:\n"
            "• Password Mode: AES-256 encryption with HMAC-SHA256 integrity\n"
            "• Organization Token Mode with authenticated AES-GCM encryption\n"
            "• Idle shutdown timer (lock Windows to protect automatic organization access)\n"
            "• Clipboard auto-clear after 5 minutes\n"
            "• Files saved as read-only with manual unlock option\n"
            "• Password strength meter during encryption setup\n"
            "• Editor content clearing after saving\n"
            "• Multi-tab support for concurrent editing\n"
            "• Windows Open With support for .erica secure documents\n"
            "• Standard keyboard shortcuts for common actions\n\n"
            "🧪 Special Thanks:\n"
            "• Sai Nay Zin Tun – Penetration Tester, for security audit and reporting\n"
            "  sainayzintun@skillforgemm.com\n"
            "• Bhone Pyae Thway – Software Tester, for QA and functional testing\n"
            "  bhonepyae359@gmail.com\n\n"
            "🌐 Website developed by Wai Yan Htun\n"
            "Contact: waiyantun2919@gmail.com\n\n"
            "For more apps or inquiries: minthuta2612@gmail.com"

        )

if __name__ == '__main__':
    ensure_windows_supported()
    set_windows_app_id()
    app = QApplication(sys.argv)
    app.setApplicationName("Erica Secure Text Editor")

    # Handle file argument
    initial_file = None
    if len(sys.argv) > 1 and os.path.exists(sys.argv[1]):
        initial_file = sys.argv[1]

    window = MainWindow(initial_file)
    window.show()
    sys.exit(app.exec())

