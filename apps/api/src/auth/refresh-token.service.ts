import { Injectable } from '@nestjs/common';
import { PrismaService } from 'src/prisma/prisma.service';
import * as bcrypt from 'bcrypt';

export type TokenMeta = {
  userAgent?: string;
  ipAddress?: string;
};

@Injectable()
export class RefreshTokenService {
  constructor(private prisma: PrismaService) {}

  async create(userId: string, rawToken: string, meta?: TokenMeta) {
    const hashed = await bcrypt.hash(rawToken, 10);

    return await this.prisma.refreshToken.create({
      data: {
        token: hashed,
        userId,
        ...meta,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
      },
    });
  }

  async validate(userId: string, rawToken: string) {
    const tokens = await this.prisma.refreshToken.findMany({
      where: {
        userId,
        expiresAt: { gt: new Date() },
      },
    });

    for (const token of tokens) {
      const isValid = await bcrypt.compare(rawToken, token.token);
      if (isValid) return token;
    }

    return null;
  }

  async revoke(tokenId: string) {
    await this.prisma.refreshToken.delete({ where: { id: tokenId } });
  }

  async revokeAllForUser(userId: string) {
    await this.prisma.refreshToken.deleteMany({ where: { userId } });
  }

  async cleanupExpired() {
    await this.prisma.refreshToken.deleteMany({
      where: { expiresAt: { lt: new Date() } },
    });
  }
}
