const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const app = express();

// 中间件
app.use(cors());
app.use(express.json());

// 连接MongoDB数据库
mongoose.connect
// 实际使用时替换为你的MongoDB连接字符串
mongoose.connect('mongodb://localhost:27017/ai_chat_app', {
  useNewUrlParser: true,
  useUnifiedTopology: true
})
.then(() => console.log('MongoDB连接成功'))
.catch(err => console.error('MongoDB连接失败:', err));

// 用户模型
const UserSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true
  },
  password: {
    type: String,
    required: true
  },
  isAdmin: {
    type: Boolean,
    default: false
  }
});

// 保存前加密密码
UserSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  
  try {
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (error) {
    next(error);
  }
});

// 验证密码方法
UserSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model('User', UserSchema);

// JWT配置
const JWT_SECRET = 'your_jwt_secret_key'; // 实际使用时更换为安全的密钥
const JWT_EXPIRE = '7d';

// 生成JWT令牌
const generateToken = (userId) => {
  return jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: JWT_EXPIRE });
};

// 保护路由的中间件
const protect = async (req, res, next) => {
  let token;
  
  if (req.headers.authorization && req.headersers.authorization.startsWith('Bearer')) {
    token = req.headers.authorization.split(' ')[1];
  }
  
  if (!token) {
    return res.status(401).json({ message: '未授权访问，没有提供令牌' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.id).select('-password');
    
    if (!user) {
      return res.status(404).json({ message: '用户不存在' });
    }
    
    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({ message: '未授权访问，令牌无效' });
  }
};

// 管理员权限中间件
const admin = (req, res, next) => {
  if (req.user && req.user.isAdmin) {
    next();
  } else {
    res.status(403).json({ message: '没有管理员权限' });
  }
};

// 注册管理员（仅首次运行时使用）
app.post('/api/admin/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    
    // 检查是否已存在管理员
    const adminExists = await User.findOne({ isAdmin: true });
    if (adminExists) {
      return res.status(400).json({ message: '管理员已存在' });
    }
    
    // 创建管理员
    const user = new User({
      username,
      password,
      isAdmin: true
    });
    
    await user.save();
    
    res.status(201).json({
      _id: user._id,
      username: user.username,
      isAdmin: user.isAdmin,
      token: generateToken(user._id)
    });
  } catch (error) {
    res.status(500).json({ message: '服务器错误', error: error.message });
  }
});

// 用户登录
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    
    // 查找用户
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ message: '用户名或密码错误' });
    }
    
    // 验证密码
    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(401).json({ message: '用户名或密码错误' });
    }
    
    res.json({
      _id: user._id,
      username: user.username,
      isAdmin: user.isAdmin,
      token: generateToken(user._id)
    });
  } catch (error) {
    res.status(500).json({ message: '服务器错误', error: error.message });
  }
});

// 获取当前用户信息
app.get('/api/auth/me', protect, async (req, res) => {
  res.json({
    _id: req.user._id,
    username: req.user.username,
    isAdmin: req.user.isAdmin
  });
});

// 添加新用户（管理员）
app.post('/api/users', protect, admin, async (req, res) => {
  try {
    const { username, password } = req.body;
    
    // 检查用户是否已存在
    const userExists = await User.findOne({ username });
    if (userExists) {
      return res.status(400).json({ message: '用户名已存在' });
    }
    
    // 创建新用户
    const user = new User({
      username,
      password
    });
    
    await user.save();
    
    res.status(201).json({
      _id: user._id,
      username: user.username,
      isAdmin: user.isAdmin
    });
  } catch (error) {
    res.status(500).json({ message: '服务器错误', error: error.message });
  }
});

// 获取所有用户（管理员）
app.get('/api/users', protect, admin, async (req, res) => {
  try {
    const users = await User.find({}).select('-password');
    res.json(users);
  } catch (error) {
    res.status(500).json({ message: '服务器错误', error: error.message });
  }
});

// 删除用户（管理员）
app.delete('/api/users/:id', protect, admin, async (req, res) => {
  try {
    // 不能删除自己
    if (req.user._id.toString() === req.params.id) {
      return res.status(400).json({ message: '不能删除自己' });
    }
    
    const user = await User.findById(req.params.id);
    if (!user) {
      return res.status(404).json({ message: '用户不存在' });
    }
    
    await user.remove();
    res.json({ message: '用户已删除' });
  } catch (error) {
    res.status(500).json({ message: '服务器错误', error: error.message });
  }
});

// 启动服务器
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`服务器运行在端口 ${PORT}`));
