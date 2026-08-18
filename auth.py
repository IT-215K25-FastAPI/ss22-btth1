# auth.py
# Module xử lý logic bảo mật: bcrypt và JWT

import bcrypt
import os
from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError
from dotenv import load_dotenv

# Nạp biến môi trường từ file .env
load_dotenv()

# Đọc SECRET_KEY từ biến môi trường
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30  # Token hết hạn sau 30 phút


# =============================================
# PHẦN 1: HÀM BĂM MẬT KHẨU VỚI BCRYPT
# =============================================

def hash_password(plain_password: str) -> str:
    """
    Băm (hash) mật khẩu người dùng bằng bcrypt.
    
    Bcrypt tự động tạo salt ngẫu nhiên và nhúng vào chuỗi hash,
    nên mỗi lần gọi hàm này với cùng mật khẩu sẽ cho kết quả khác nhau.
    
    Tham số:
        plain_password (str): Mật khẩu gốc chưa băm.
    
    Trả về:
        str: Chuỗi mật khẩu đã được băm, an toàn để lưu vào database.
    """
    # Chuyển mật khẩu sang dạng bytes (bcrypt yêu cầu bytes)
    password_bytes = plain_password.encode("utf-8")
    
    # Tạo salt ngẫu nhiên (12 rounds = mức độ bảo mật cân bằng)
    salt = bcrypt.gensalt(rounds=12)
    
    # Băm mật khẩu kèm salt
    hashed = bcrypt.hashpw(password_bytes, salt)
    
    # Trả về chuỗi dạng string để lưu vào database
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Kiểm tra mật khẩu người dùng nhập vào có khớp với hash đã lưu không.
    
    Bcrypt tự trích xuất salt từ chuỗi hash để so sánh, nên không cần
    truyền salt riêng.
    
    Tham số:
        plain_password (str): Mật khẩu gốc người dùng vừa nhập.
        hashed_password (str): Chuỗi hash đã lưu trong database.
    
    Trả về:
        bool: True nếu mật khẩu khớp, False nếu không khớp.
    """
    password_bytes = plain_password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")
    
    return bcrypt.checkpw(password_bytes, hashed_bytes)


# =============================================
# PHẦN 2: HÀM TẠO VÀ GIẢI MÃ JWT
# =============================================

def create_access_token(username: str) -> str:
    """
    Tạo JWT Access Token cho người dùng sau khi đăng nhập thành công.
    
    Cấu trúc JWT:
    - Header: {"alg": "HS256", "typ": "JWT"}
    - Payload: {"sub": username, "iat": thời_gian_tạo, "exp": thời_gian_hết_hạn}
    - Signature: HMACSHA256(base64(header) + "." + base64(payload), SECRET_KEY)
    
    Tham số:
        username (str): Tên người dùng để đưa vào claim "sub".
    
    Trả về:
        str: Chuỗi JWT hoàn chỉnh (3 phần ngăn cách bởi dấu chấm).
    """
    # Lấy thời gian hiện tại (UTC)
    now = datetime.now(timezone.utc)
    
    # Xây dựng payload với các claim tiêu chuẩn
    payload = {
        "sub": username,                                          # Subject: ai sở hữu token
        "iat": now,                                               # Issued At: thời gian tạo
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)  # Expiration: hết hạn sau 30 phút
    }
    
    # Ký và mã hóa JWT bằng SECRET_KEY
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    
    return token


def decode_access_token(token: str) -> dict:
    """
    Giải mã và xác thực JWT.
    
    Hàm này:
    1. Xác thực chữ ký của token bằng SECRET_KEY.
    2. Kiểm tra thời hạn (exp) - nếu hết hạn sẽ ném ra JWTError.
    3. Trả về payload nếu token hợp lệ.
    
    Tham số:
        token (str): Chuỗi JWT cần giải mã.
    
    Trả về:
        dict: Payload của token nếu hợp lệ.
    
    Ném ra:
        JWTError: Nếu token không hợp lệ hoặc hết hạn.
    """
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    return payload
