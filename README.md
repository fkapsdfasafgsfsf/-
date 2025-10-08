S_DES/
├── sdes/
│   ├── __init__.py
│   └── sdes.py              # S-DES 算法核心
├── gui/
│   ├── __init__.py
│   └── gui.py               # 中文图形界面
├── cli/
│   ├── __init__.py
│   └── cli.py               # 命令行交互版
├── docs/
│   ├── 用户指南.md
│   └── 开发手册.md
└── README.md



# -# S-DES 加密工具 用户指南

## 一、简介
本工具为简化版 DES（S-DES）算法的演示与实验程序，支持：
- 文本加密、解密
- 暴力破解分析
- 图形界面与命令行双模式

---

## 二、运行环境
- Python 3.8 以上
- 依赖库：PyQt5（仅图形界面版需要）

安装命令：
```bash
pip install pyqt5
