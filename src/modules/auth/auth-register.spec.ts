import { INestApplication, ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import request, { type Response } from 'supertest';
import type { App } from 'supertest/types';
import { validateEnv, type AppConfig } from '../../config/env.schema';
import { TokenService } from '../token/token.service';
import { USER_ROLE_REPOSITORY } from '../user/interfaces/user-role-repository.interface';
import {
  USER_REPOSITORY,
  type CreateUserInput,
} from '../user/interfaces/user-repository.interface';
import { UserService } from '../user/user.service';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

describe('POST /auth/register role assignment', () => {
  const userId = 'user-1';
  const payload = { username: 'tester', password: 'test-password' };
  const users = {
    findByUsername: jest.fn().mockResolvedValue(null),
    createWithDefaultRole: jest.fn((input: CreateUserInput) =>
      Promise.resolve({
        ...input,
        id: userId,
        metadata: {},
        createdAt: new Date(),
        updatedAt: new Date(),
      }),
    ),
  };
  const userRoles = { listRoleNames: jest.fn() };
  const tokenPair = { accessToken: 'access', refreshToken: 'refresh' };
  const tokens = { issueTokenPair: jest.fn().mockResolvedValue(tokenPair) };
  let app: INestApplication<App>;

  beforeAll(async () => {
    const config = validateEnv({
      DATABASE_PROVIDER: 'postgresql',
      DATABASE_URL: 'postgres://unused',
      JWT_SECRET: 'test-secret-1234567890abc',
      AUTH_DEFAULT_ROLE: 'user',
      AUTH_ALLOWED_ROLES: 'user,member,admin,super_admin',
      BCRYPT_COST: '4',
    });
    const module = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        AuthService,
        UserService,
        {
          provide: ConfigService,
          useValue: { get: (key: keyof AppConfig) => config[key] },
        },
        { provide: USER_REPOSITORY, useValue: users },
        { provide: USER_ROLE_REPOSITORY, useValue: userRoles },
        { provide: TokenService, useValue: tokens },
      ],
    }).compile();
    app = module.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        transform: true,
        forbidNonWhitelisted: true,
      }),
    );
    await app.init();
  });

  beforeEach(() => jest.clearAllMocks());
  afterAll(async () => app?.close());

  it.each([
    { label: 'omitted role', roleFields: {} },
    { label: 'explicit default role', roleFields: { role: 'user' } },
  ])(
    'returns 201 and assigns the default role for $label',
    async ({ roleFields }) => {
      const assignedRole = 'user';
      userRoles.listRoleNames.mockResolvedValueOnce([assignedRole]);

      const response = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ ...payload, ...roleFields })
        .expect(201);

      expect(users.createWithDefaultRole).toHaveBeenCalledWith(
        expect.objectContaining({ defaultRole: assignedRole }),
      );
      expect(userRoles.listRoleNames).toHaveBeenCalledWith(userId);
      expect(tokens.issueTokenPair).toHaveBeenCalledWith(
        userId,
        [assignedRole],
        expect.any(Object),
      );
      expect(response.body).toMatchObject({
        user: { defaultRole: assignedRole, roles: [assignedRole] },
        tokens: tokenPair,
      });
    },
  );

  function expectNoRegistration(response: Response) {
    expect(response.body).not.toHaveProperty('user');
    expect(response.body).not.toHaveProperty('tokens');
    expect(users.createWithDefaultRole).not.toHaveBeenCalled();
    expect(tokens.issueTokenPair).not.toHaveBeenCalled();
  }

  it.each(['member', 'admin', 'super_admin', 'unlisted'])(
    'returns 403 for non-default role %s without registering or issuing tokens',
    async (role) => {
      const response = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ ...payload, role })
        .expect(403);

      expectNoRegistration(response);
    },
  );

  it.each([null, '', 123, false, {}, ['member']])(
    'returns 400 for invalid role %j',
    async (role) => {
      const response = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ ...payload, role })
        .expect(400);

      expectNoRegistration(response);
    },
  );
});
