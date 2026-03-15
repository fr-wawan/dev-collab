import { Injectable, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { UsersService } from 'src/users/users.service';
import { RefreshTokenService, TokenMeta } from './refresh-token.service';
import { RegisterDto } from '@/devcollab/schemas';
import { Prisma, User } from 'generated/prisma/client';

@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private refreshTokenService: RefreshTokenService,
    private jwtService: JwtService,
    private config: ConfigService,
  ) {}

  async register(dto: RegisterDto, meta?: TokenMeta) {
    const user = await this.usersService.create({
      email: dto.email,
      name: dto.name,
      password: dto.password,
    });

    return this.issueTokens(user.id, user.email, meta);
  }

  async login(user: User, meta?: TokenMeta) {
    return this.issueTokens(user.id, user.email, meta);
  }

  async refreshTokens(userId: string, oldTokenId: string, meta?: TokenMeta) {
    const user = await this.usersService.findById(userId);
    if (!user) throw new NotFoundException('User not found');

    await this.refreshTokenService.revoke(oldTokenId);

    return this.issueTokens(user.id, user.email, meta);
  }

  async validateUser(email: string, password: string) {
    const user = await this.usersService.findByEmailWithPassword(email);
    if (!user) return null;

    const valid = await this.usersService.validatePassword(user.id, password);
    if (!valid) return null;

    const { password: _, ...result } = user;

    return result;
  }

  private async issueTokens(userId: string, email: string, meta?: TokenMeta) {
    const payload = { sub: userId, email };

    const [accessToken, refreshToken] = await Promise.all([
      this.jwtService.signAsync(payload, {
        secret: this.config.getOrThrow('JWT_ACCESS_SECRET'),
        expiresIn: '15m',
      }),
      this.jwtService.signAsync(payload, {
        secret: this.config.getOrThrow('JWT_REFRESH_SECRET'),
        expiresIn: '7d',
      }),
    ]);

    await this.refreshTokenService.create(userId, refreshToken, meta);

    return { accessToken, refreshToken: refreshToken };
  }
}
