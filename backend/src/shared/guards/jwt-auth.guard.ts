import { Injectable, UnauthorizedException } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { AuthService } from '../../auth/auth.service';

@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(private authService: AuthService) {
    super();
  }

  handleRequest(err, user, info, context) {
    if (err) throw err;

    const req =
      context && context.switchToHttp
        ? context.switchToHttp().getRequest()
        : undefined;
    const authHeader =
      req && req.headers ? String(req.headers['authorization'] || '') : '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : undefined;

    if (!user) throw new UnauthorizedException();

    if (this.authService && this.authService.isTokenBlacklisted(token)) {
      throw new UnauthorizedException();
    }

    return user;
  }
}
