# 导入Flask框架核心模块：Flask应用、请求对象、JSON响应
from flask import Flask, request, jsonify
# 导入哈希加密库，用于密码加密
import hashlib

# 初始化Flask Web应用
app = Flask(__name__)

# ==================== 安全配置区 ====================
# 定义加密盐值（增加密码复杂度，防止被破解）
salt = "test_salt_123"
# 定义系统正确的原始密码
correct_pw = "test123"
# 实时计算：正确密码 + 盐值 经过SHA256加密后的哈希值（后台只存这个，不存明文密码）
correct_hash = hashlib.sha256((correct_pw + salt).encode()).hexdigest()

# 用户数据库（模拟）：存储用户名、加密哈希、盐值，绝对不存明文密码
user_data = {
    "testuser": {
        "hash": correct_hash,  # 加密后的密码
        "salt": salt           # 加密用的盐值
    }
}

# 全局字典：记录每个IP地址的登录请求次数（用于防爆破限流）
request_count = {}
# SQL注入拦截黑名单：检测到这些关键词直接拒绝请求
block_list = ["or 1=1", "union select", "'--"]

# ==================== 前端页面路由 ====================
# 根路径：访问 http://127.0.0.1:5000 显示登录页面
@app.route('/')
def index():
    # 直接返回HTML+CSS+JS代码，渲染银行登录界面
    html = '''
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Secure Online Banking</title>
<style>
/* 页面样式：居中、美观 */
body{background:#f0f4f8;font-family:Arial;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;}
.box{background:#fff;padding:40px;border-radius:10px;box-shadow:0 0 15px #ccc;width:350px;}
h2{color:#003366;text-align:center;margin:0 0 30px;}
input{width:100%;box-sizing:border-box;padding:12px;margin:10px 0;border:1px solid #ddd;border-radius:5px;font-size:16px;}
button{width:100%;padding:12px;background:#003366;color:#fff;border:none;border-radius:5px;font-size:16px;cursor:pointer;}
#msg{margin-top:18px;text-align:center;font-weight:bold;}
</style>
</head>
<body>
<div class="box">
<h2>Secure Online Banking</h2>
<!-- 用户名输入框，默认填好 testuser -->
<input id="u" value="testuser" placeholder="Username">
<!-- 密码输入框 -->
<input id="p" type="password" placeholder="Password">
<!-- 登录按钮，点击执行login函数 -->
<button onclick="login()">Sign In</button>
<!-- 提示信息区域：显示成功/错误 -->
<div id="msg"></div>
</div>

<script>
// 前端JS登录逻辑：异步发送请求到后端
async function login(){
    // 向后端 /login 发送POST请求，传递用户名和密码
    let res=await fetch("/login",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({username:u.value,password:p.value})
    });
    // 获取后端返回的结果
    let d=await res.json();
    // 把结果显示在页面上
    msg.innerText=JSON.stringify(d);
    // 错误显示红色，成功显示绿色
    msg.style.color=d.error?"red":"green";
}
</script>
</body>
</html>
    '''
    return html

# ==================== 后端登录接口（核心安全逻辑） ====================
# 登录接口：接收前端传来的账号密码进行校验
@app.route('/login', methods=['POST'])
def login():
    # ========== 安全防护1：IP限流，防暴力破解 ==========
    # 获取当前请求的客户端IP地址
    ip = request.remote_addr
    # 该IP登录次数 +1，如果没有记录则默认为0
    request_count[ip] = request_count.get(ip, 0) + 1
    # 如果同一IP请求超过5次，直接返回429错误（拦截攻击）
    if request_count[ip] > 5:
        return jsonify({"error":"Too many requests"}), 429

    # ========== 密码校验逻辑 ==========
    # 从前端请求中获取用户名和密码
    username = request.json.get("username")
    password = request.json.get("password")
    # 在用户库中查找该用户
    user = user_data.get(username)
    
    # 如果用户不存在，返回401未授权
    if not user:
        return jsonify({"error":"User not found"}), 401

    # ========== 安全防护2：密码加盐哈希校验 ==========
    # 把用户输入的密码 + 盐值 做SHA256加密
    real_hash = hashlib.sha256((password + user["salt"]).encode()).hexdigest()
    # 对比加密后的结果是否和后台存储的一致
    if real_hash == user["hash"]:
        # 一致：登录成功
        return jsonify({"message":"Login success"})
    # 不一致：密码错误
    return jsonify({"error":"Wrong password"}), 401

# ==================== 后端数据接口（防SQL注入） ====================
# 模拟银行数据接口，测试SQL注入防护
@app.route('/api/data')
def data():
    # 获取URL中的参数 id
    arg = request.args.get("id", "").lower()
    
    # ========== 安全防护3：WAF关键词拦截，防SQL注入 ==========
    # 遍历黑名单，检查参数是否包含注入关键词
    for word in block_list:
        if word in arg:
            # 包含危险字符，直接拦截
            return jsonify({"error":"WAF blocked: SQL Injection"}), 403
    
    # 安全请求，返回正常数据
    return jsonify({"data":"Safe banking account data"})

# 启动应用
if __name__ == "__main__":
    # 开启调试模式，端口号5000
    app.run(debug=True, port=5000)