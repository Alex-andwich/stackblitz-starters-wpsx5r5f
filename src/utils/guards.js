import { GraphQLError } from 'graphql';

export function requireAuth(context) {
  if (!context?.user || !context.user.isActive) {
    throw new GraphQLError('Authentication required', {
      extensions: { code: 'UNAUTHENTICATED' },
    });
  }
  return context.user;
}

export function requireAdmin(context) {
  const user = requireAuth(context);
  if (user.role !== 'ADMIN') {
    throw new GraphQLError('Admin access required', {
      extensions: { code: 'FORBIDDEN' },
    });
  }
  return user;
}
