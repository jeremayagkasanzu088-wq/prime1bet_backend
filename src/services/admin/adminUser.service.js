// services/admin/adminUser.service.js

const userRepository = require('../../repositories/user/user.repository');
const CustomExceptions = require('../../middleware/CustomExceptions');
const responseBuilder = require('../../utils/response.builder');

function safeUser(user) {
  if (!user) return null;
  const json = user.toJSON ? user.toJSON() : user;
  const { password, ...safe } = json;
  return safe;
}

// Orodha ya watumiaji wote (admin pekee) - hutumia getAllUsers
const getUsers = async ({ search = '', limit = 50, offset = 0 } = {}) => {
  const intLimit = parseInt(limit, 10) || 50;
  const intOffset = parseInt(offset, 10) || 0;

  const { rows, count } = await userRepository.getAllUsers({
    search,
    limit: intLimit,
    offset: intOffset
  });

  const users = rows.map(safeUser);

  return responseBuilder.success({
    status: 200,
    message: 'Users retrieved',
    data: {
      users,
      total: count,
      hasMore: intOffset + users.length < count,
      limit: intLimit,
      offset: intOffset
    }
  });
};

const getUserById = async (userId) => {
  const user = await userRepository.findById(userId);
  if (!user) {
    throw new CustomExceptions('User not found', 404);
  }
  return responseBuilder.success({
    status: 200,
    message: 'User retrieved',
    data: safeUser(user)
  });
};

const getUserByPhone = async (phone) => {
  const user = await userRepository.getUserByPhoneAdmin(phone);
  if (!user) {
    throw new CustomExceptions('User not found', 404);
  }
  return responseBuilder.success({
    status: 200,
    message: 'User retrieved',
    data: safeUser(user)
  });
};

// Badilisha balance: action = 'set' | 'add' | 'deduct'
const adjustBalance = async (userId, action, amount) => {
  const numericAmount = parseFloat(amount);
  if (isNaN(numericAmount)) {
    throw new CustomExceptions('Invalid amount', 400);
  }

  let updated;
  if (action === 'set') {
    updated = await userRepository.adminSetBalance(userId, numericAmount);
  } else if (action === 'add') {
    updated = await userRepository.adminAddBalance(userId, numericAmount);
  } else if (action === 'deduct') {
    if (numericAmount <= 0) {
      throw new CustomExceptions('Invalid amount', 400);
    }
    updated = await userRepository.adminDeductBalance(userId, numericAmount);
  } else {
    throw new CustomExceptions("Invalid action - tumia 'set', 'add' au 'deduct'", 400);
  }

  if (!updated) {
    throw new CustomExceptions('User not found', 404);
  }

  return responseBuilder.success({
    status: 200,
    message: 'Balance updated successfully',
    data: safeUser(updated)
  });
};

const PRIVILEGED_ROLES = ['ADMIN', 'SUPER_ADMIN'];
// SUPER_ADMIN haipewi kupitia API - inawekwa moja kwa moja kwenye database.
const ASSIGNABLE_ROLES = ['USER', 'AGENT', 'ADMIN'];

const deleteUser = async (userId, actingAdminId) => {
  const user = await userRepository.findById(userId);
  if (!user) {
    throw new CustomExceptions('User not found', 404);
  }
  if (String(userId) === String(actingAdminId)) {
    throw new CustomExceptions('You cannot delete your own account', 400);
  }
  if (user.role === 'SUPER_ADMIN') {
    throw new CustomExceptions('Super Admin cannot be removed or deleted', 403);
  }
  if (PRIVILEGED_ROLES.includes(user.role) && await userRepository.countAdmins() <= 1) {
    throw new CustomExceptions('At least one admin account must remain', 409);
  }

  const deleted = await userRepository.deleteUser(userId);
  if (!deleted) {
    throw new CustomExceptions('User not found', 404);
  }
  return responseBuilder.success({
    status: 200,
    message: 'User deleted successfully',
    data: { id: userId }
  });
};

const updateUserRole = async (userId, role, actingAdminId) => {
  if (role === 'SUPER_ADMIN') {
    throw new CustomExceptions('SUPER_ADMIN role cannot be assigned here. It can only be set directly in the database.', 403);
  }
  if (!ASSIGNABLE_ROLES.includes(role)) {
    throw new CustomExceptions(`Invalid role - use ${ASSIGNABLE_ROLES.map(r => `'${r}'`).join(', ')}`, 400);
  }

  const user = await userRepository.findById(userId);
  if (!user) {
    throw new CustomExceptions('User not found', 404);
  }
  if (user.role === 'SUPER_ADMIN') {
    throw new CustomExceptions('Super Admin cannot be revoked or changed', 403);
  }
  if (String(userId) === String(actingAdminId)) {
    throw new CustomExceptions('You cannot change your own admin role', 400);
  }
  if (user.role === role) {
    return responseBuilder.success({
      status: 200,
      message: `User role is already ${role}`,
      data: safeUser(user),
    });
  }
  if (PRIVILEGED_ROLES.includes(user.role) && !PRIVILEGED_ROLES.includes(role) && await userRepository.countAdmins() <= 1) {
    throw new CustomExceptions('At least one admin account must remain', 409);
  }

  const updated = await userRepository.updateRole(userId, role);
  return responseBuilder.success({
    status: 200,
    message: `User role updated to ${role}`,
    data: safeUser(updated),
  });
};

module.exports = {
  getUsers,
  getUserById,
  getUserByPhone,
  adjustBalance,
  deleteUser,
  updateUserRole
};