# gui/gui.py （完全中文化版本）
from PyQt5 import QtWidgets, QtCore
from sdes.sdes import encrypt_text, decrypt_text, brute_force
import sys

class SDESTool(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("简化版 DES 加密工具（S-DES）")
        self.setGeometry(300, 200, 600, 400)
        self.init_ui()

    def init_ui(self):
        layout = QtWidgets.QVBoxLayout()

        # 明文输入
        self.plain_label = QtWidgets.QLabel("明文：")
        self.plain_text = QtWidgets.QLineEdit()
        layout.addWidget(self.plain_label)
        layout.addWidget(self.plain_text)

        # 密钥输入
        self.key_label = QtWidgets.QLabel("密钥（10 位二进制，如 1010000010）：")
        self.key_text = QtWidgets.QLineEdit()
        layout.addWidget(self.key_label)
        layout.addWidget(self.key_text)

        # 按钮行
        btn_layout = QtWidgets.QHBoxLayout()
        self.encrypt_btn = QtWidgets.QPushButton("加密")
        self.decrypt_btn = QtWidgets.QPushButton("解密")
        self.bruteforce_btn = QtWidgets.QPushButton("暴力破解")
        btn_layout.addWidget(self.encrypt_btn)
        btn_layout.addWidget(self.decrypt_btn)
        btn_layout.addWidget(self.bruteforce_btn)
        layout.addLayout(btn_layout)

        # 输出框
        self.output_label = QtWidgets.QLabel("输出结果：")
        self.output_box = QtWidgets.QTextEdit()
        self.output_box.setReadOnly(True)
        layout.addWidget(self.output_label)
        layout.addWidget(self.output_box)

        # 状态栏（底部）
        self.status = QtWidgets.QLabel("就绪")
        layout.addWidget(self.status)

        self.setLayout(layout)

        # 绑定信号
        self.encrypt_btn.clicked.connect(self.do_encrypt)
        self.decrypt_btn.clicked.connect(self.do_decrypt)
        self.bruteforce_btn.clicked.connect(self.do_bruteforce)

    def do_encrypt(self):
        pt = self.plain_text.text().strip()
        key = self.key_text.text().strip()
        if not pt or not key:
            self.status.setText("⚠️ 请填写明文和密钥。")
            return
        try:
            result = encrypt_text(pt, key)
            self.output_box.setPlainText(f"密文（十六进制）：\n{result}")
            self.status.setText("✅ 加密成功。")
        except Exception as e:
            self.status.setText("❌ 错误：" + str(e))

    def do_decrypt(self):
        ct = self.plain_text.text().strip()
        key = self.key_text.text().strip()
        if not ct or not key:
            self.status.setText("⚠️ 请填写密文和密钥。")
            return
        try:
            result = decrypt_text(ct, key)
            self.output_box.setPlainText(f"解密结果：\n{result}")
            self.status.setText("✅ 解密成功。")
        except Exception as e:
            self.status.setText("❌ 错误：" + str(e))

    def do_bruteforce(self):
        ct = self.plain_text.text().strip()
        if not ct:
            self.status.setText("⚠️ 请填写密文（十六进制）。")
            return
        try:
            self.status.setText("⏳ 正在暴力破解，请稍候……")
            QtWidgets.QApplication.processEvents()
            results = brute_force(None, ct)
            out_text = f"共找到 {len(results)} 个可能结果（显示前 20 个）：\n\n"
            for k, p in results[:20]:
                out_text += f"密钥：{k}  → 明文：{p}\n"
            self.output_box.setPlainText(out_text)
            self.status.setText("✅ 暴力破解完成。")
        except Exception as e:
            self.status.setText("❌ 错误：" + str(e))

def main():
    app = QtWidgets.QApplication(sys.argv)
    window = SDESTool()
    window.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
