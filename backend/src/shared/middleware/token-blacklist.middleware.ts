import { Injectable, NestMiddleware } from '@nestjs/common';
import type { Request, Response, NextFunction } from 'express';
import { AuthService } from '../../auth/auth.service';

@Injectable()
export class TokenBlacklistMiddleware implements NestMiddleware {
  constructor(private readonly authService: AuthService) {}

  use(req: Request, res: Response, next: NextFunction) {
    try {
      const auth = String(req.headers['authorization'] || '');
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
      if (token && this.authService.isTokenBlacklisted(token)) {
        res.status(401).json({ statusCode: 401, message: 'Unauthorized' });
        return;
      }
    } catch (e) {
    }
    next();
  }
}
