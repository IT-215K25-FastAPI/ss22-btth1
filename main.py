# main.py
# Ứng dụng FastAPI chính cho hệ thống DevConnect
# Chứa toàn bộ các API Endpoint: register, login, profile

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
from jose import JWTError

from database import users_db
from auth import hash_password, verify_password, create_access_token, decode_access_token

# Khởi tạo ứng dụng FastAPI
app = FastAPI(
    title="DevConnect Authentication API",
    description="Hệ thống xác thực an toàn sử dụng bcrypt & JWT",
    version="1.0.0"
)


# =============================================
# SCHEMA - Định nghĩa cấu trúc dữ liệu đầu vào
# =============================================

class RegisterRequest(BaseModel):
    """Schema cho request đăng ký tài khoản."""
    username: str
    password: str


class LoginRequest(BaseModel):
    """Schema cho request đăng nhập."""
    username: str
    password: str


# =============================================
# PHẦN 1: API ĐĂNG KÝ TÀI KHOẢN
# =============================================

@app.post("/api/register")
def register(data: RegisterRequest):
    """
    API Đăng ký tài khoản mới.
    
    Quy trình:
    1. Kiểm tra username đã tồn tại chưa.
    2. Hash mật khẩu bằng bcrypt (kèm salt tự động).
    3. Lưu username và hashed_password vào database.
    
    Đầu vào:
        - username: Tên đăng nhập
        - password: Mật khẩu gốc
    
    Đầu ra:
        - 200 OK: Đăng ký thành công
        - 400 Bad Request: Username đã tồn tại
    """
    # Bước 1: Kiểm tra username đã tồn tại chưa
    if data.username in users_db:
        raise HTTPException(status_code=400, detail="Username đã tồn tại.")
    
    # Bước 2: Hash mật khẩu trước khi lưu vào database
    hashed = hash_password(data.password)
    
    # Bước 3: Lưu vào database (KHÔNG lưu mật khẩu gốc)
    users_db[data.username] = {
        "username": data.username,
        "hashed_password": hashed
    }
    
    return {
        "message": "Đăng ký tài khoản thành công!",
        "username": data.username
    }


# =============================================
# PHẦN 2 & 3: API ĐĂNG NHẬP & CẤP PHÁT JWT
# =============================================

@app.post("/api/login")
def login(data: LoginRequest):
    """
    API Đăng nhập và cấp phát Access Token (JWT).
    
    Quy trình:
    1. Tìm người dùng trong database theo username.
    2. Dùng bcrypt.checkpw() để so khớp mật khẩu với hash đã lưu.
    3. Nếu đúng, tạo JWT với các claim: sub, iat, exp.
    4. Trả về JWT cho client.
    
    Đầu vào:
        - username: Tên đăng nhập
        - password: Mật khẩu gốc
    
    Đầu ra:
        - 200 OK: JWT access_token
        - 401 Unauthorized: Thông tin đăng nhập không đúng
    """
    # Bước 1: Tìm người dùng trong database
    user = users_db.get(data.username)
    
    # Bước 2: Kiểm tra user tồn tại và mật khẩu có khớp không
    # Dùng thông báo chung chung để tránh lộ thông tin (không nói rõ sai username hay sai password)
    if user is None or not verify_password(data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )
    
    # Bước 3: Tạo JWT Access Token
    access_token = create_access_token(username=data.username)
    
    # Bước 4: Trả về token cho client
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "message": "Đăng nhập thành công!"
    }


# =============================================
# PHẦN 4: API PROTECTED ROUTE (kiểm tra token)
# =============================================

@app.get("/api/profile")
def get_profile(authorization: str = Header(None)):
    """
    API Protected Route - Kiểm tra JWT và trả về thông tin người dùng.
    
    Quy trình:
    1. Đọc JWT từ Header: Authorization: Bearer <token>.
    2. Giải mã và xác thực chữ ký bằng SECRET_KEY.
    3. Kiểm tra thời hạn token (exp).
    4. Trả về lời chào nếu token hợp lệ.
    
    Đầu vào (Header):
        - Authorization: Bearer <jwt_token>
    
    Đầu ra:
        - 200 OK: Lời chào với username
        - 401 Unauthorized: Token không hợp lệ hoặc hết hạn
    """
    # Bước 1: Kiểm tra header Authorization có tồn tại không
    if authorization is None:
        raise HTTPException(
            status_code=401,
            detail="Thiếu Authorization header. Định dạng: Bearer <token>"
        )
    
    # Bước 2: Tách lấy token từ chuỗi "Bearer <token>"
    parts = authorization.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Định dạng Authorization không đúng. Phải là: Bearer <token>"
        )
    
    token = parts[1]
    
    # Bước 3: Giải mã và xác thực token
    try:
        payload = decode_access_token(token)
    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Token không hợp lệ hoặc đã hết hạn."
        )
    
    # Bước 4: Lấy username từ claim "sub"
    username = payload.get("sub")
    if username is None:
        raise HTTPException(status_code=401, detail="Token không hợp lệ.")
    
    # Bước 5: Trả về lời chào
    return {
        "message": f"Welcome, {username}!",
        "username": username
    }


# =============================================
# ENDPOINT KIỂM TRA SERVER
# =============================================

@app.get("/")
def root():
    """Endpoint kiểm tra server đang chạy."""
    return {"message": "DevConnect Authentication API đang hoạt động!"}
