import { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';
import { apiLogger } from '../../config/logger';

export class AppError extends Error {
  constructor(
    public statusCode: number,
    message: string,
    public code?: string
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export function errorHandler(
  err: Error,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  // Zod validation errors → 400 with field details
  if (err instanceof ZodError) {
    const fields = err.errors.map(e => ({ path: e.path.join('.'), message: e.message }));
    apiLogger.warn({ fields, url: req.url }, 'Validation failed');
    res.status(400).json({ error: 'Validation failed', fields });
    return;
  }

  // Our own application errors
  if (err instanceof AppError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
    });
    return;
  }

  // PostgreSQL unique constraint violation
  if ((err as any).code === '23505') {
    res.status(409).json({ error: 'Resource already exists' });
    return;
  }

  // Unexpected errors — log and return generic message
  apiLogger.error({ err, url: req.url, method: req.method }, 'Unhandled error');
  res.status(500).json({ error: 'Internal server error' });
}

export function notFoundHandler(req: Request, res: Response): void {
  res.status(404).json({ error: `Route ${req.method} ${req.path} not found` });
}
