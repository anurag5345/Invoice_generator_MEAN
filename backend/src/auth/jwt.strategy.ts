import {
  Injectable,
  UnauthorizedException,
  Inject,
  forwardRef,
} from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { UsersService } from '../feature/users/users.service';
import { User } from '../feature/users/users.model';
import { AuthService } from './auth.service';

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(
    private usersService: UsersService,
    private authService: AuthService,
  ) {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      secretOrKey: process.env.JWT_SECRET,
    });
  }

  async validate(
    payload: { id?: number; sub?: number; email?: string },
    done?: any,
  ) {
    const id = payload.id ?? payload.sub;
    if (!id) throw new UnauthorizedException();

    const user = await this.usersService.findById(id);
    if (!user) throw new UnauthorizedException();

    return { id: user.id, email: (user as User).email };
  }
}
