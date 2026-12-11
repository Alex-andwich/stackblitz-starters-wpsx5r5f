import mongoose from 'mongoose';
import { GraphQLError } from 'graphql';
import { User } from '../../models/User.js';
import { Profile } from '../../models/Profile.js';
import { AccessLog } from '../../models/AccessLog.js';
import { hashPassword, comparePassword, signToken } from '../../utils/auth.js';
import { requireAuth, requireAdmin } from '../../utils/guards.js';

export const userResolvers = {
  Query: {
    me: (_parent, _args, context) => requireAuth(context),
    users: async (_parent, _args, context) => {
      requireAdmin(context);
      return User.find().sort({ createdAt: -1 });
    },
  },

  Mutation: {
    register: async (_parent, { input }) => {
      const username = input.username.trim();
      const email = input.email.trim().toLowerCase();
      const firstName = input.firstName.trim();
      const lastName = input.lastName.trim();
      const phone = input.phone?.trim() || '';

      if (!username || !email || !firstName || !lastName) {
        throw new GraphQLError('All required fields must be filled', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      if (input.password.length < 6) {
        throw new GraphQLError('Password must be at least 6 characters long', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      const existingUser = await User.findOne({ $or: [{ email }, { username }] });
      if (existingUser) {
        throw new GraphQLError('Username or email is already registered', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      const hashedPassword = await hashPassword(input.password);

      const user = await User.create({
        username,
        email,
        password: hashedPassword,
        role: 'USER',
      });

      try {
        await Profile.create({ user: user._id, firstName, lastName, phone });
      } catch (error) {
        await User.findByIdAndDelete(user._id);
        throw error;
      }

      const token = signToken(user);
      return { token, user };
    },

    login: async (_parent, { input }) => {
      const email = input.email.trim().toLowerCase();
      const user = await User.findOne({ email });

      if (!user) {
        await AccessLog.create({ email, status: 'FAILED', reason: 'Invalid credentials' });
        throw new GraphQLError('Invalid credentials', {
          extensions: { code: 'UNAUTHENTICATED' },
        });
      }

      if (!user.isActive) {
        await AccessLog.create({
          user: user._id,
          email,
          status: 'FAILED',
          reason: 'User deactivated',
        });
        throw new GraphQLError('User account is deactivated', {
          extensions: { code: 'FORBIDDEN' },
        });
      }

      const isValidPassword = await comparePassword(input.password, user.password);
      if (!isValidPassword) {
        await AccessLog.create({
          user: user._id,
          email,
          status: 'FAILED',
          reason: 'Invalid credentials',
        });
        throw new GraphQLError('Invalid credentials', {
          extensions: { code: 'UNAUTHENTICATED' },
        });
      }

      await AccessLog.create({ user: user._id, email, status: 'SUCCESS' });
      const token = signToken(user);
      return { token, user };
    },

    deactivateUser: async (_parent, { userId }, context) => {
      const admin = requireAdmin(context);

      if (!mongoose.Types.ObjectId.isValid(userId)) {
        throw new GraphQLError('Invalid user ID', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      if (admin._id.toString() === userId) {
        throw new GraphQLError('You cannot deactivate your own account', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      const user = await User.findById(userId);
      if (!user) {
        throw new GraphQLError('User not found', {
          extensions: { code: 'NOT_FOUND' },
        });
      }

      if (!user.isActive) {
        throw new GraphQLError('User is already deactivated', {
          extensions: { code: 'BAD_USER_INPUT' },
        });
      }

      user.isActive = false;
      user.deletedAt = new Date();
      await user.save();

      return user;
    },
  },

  User: {
    profile: (parent) => Profile.findOne({ user: parent._id }),
    createdAt: (parent) => parent.createdAt.toISOString(),
    deletedAt: (parent) => (parent.deletedAt ? parent.deletedAt.toISOString() : null),
  },
};