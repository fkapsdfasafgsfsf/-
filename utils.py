# sdes/utils.py
"""
辅助工具：位转换、格式校验、测试向量等
"""

from typing import List

def bits_from_int(x: int, width: int) -> List[int]:
    return [(x >> (width-1-i)) & 1 for i in range(width)]

def int_from_bits(bits: List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | (b & 1)
    return v

def validate_key_string(s: str) -> bool:
    return len(s) == 10 and set(s) <= {'0','1'}
