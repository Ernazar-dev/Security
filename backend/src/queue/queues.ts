import Bull from 'bull';
import { env } from '../config/env';
import { queueLogger } from '../config/logger';


export interface ScanJobData {
  scanId: string;
  userId: string;
}

export interface AiAnalysisJobData {
  vulnerabilityId: string;
  scanId: string;
}

export interface ReportJobData {
  scanId: string;
}


const defaultOpts: Bull.QueueOptions = {
  redis: env.REDIS_URL,
  defaultJobOptions: {
    attempts: 3,
    backoff: { type: 'exponential', delay: 2000 },
    removeOnComplete: 100,   
    removeOnFail: 200,
  },
};

export const scanQueue        = new Bull<ScanJobData>('scans', defaultOpts);
export const aiAnalysisQueue  = new Bull<AiAnalysisJobData>('ai-analysis', defaultOpts);
export const reportQueue      = new Bull<ReportJobData>('reports', defaultOpts);

[scanQueue, aiAnalysisQueue, reportQueue].forEach(q => {
  q.on('error', (err) => queueLogger.error({ queue: q.name, err }, 'Queue error'));
  q.on('failed', (job, err) =>
    queueLogger.error({ queue: q.name, jobId: job.id, err }, 'Job failed')
  );
  q.on('completed', (job) =>
    queueLogger.info({ queue: q.name, jobId: job.id }, 'Job completed')
  );
});

export async function enqueueScan(data: ScanJobData): Promise<Bull.Job<ScanJobData>> {
  const job = await scanQueue.add(data, {
    jobId: data.scanId,  // Deduplicate by scan ID
  });
  queueLogger.info({ scanId: data.scanId, jobId: job.id }, 'Scan enqueued');
  return job;
}

export async function enqueueAiAnalyses(
  vulnIds: string[],
  scanId: string
): Promise<void> {
  const jobs = vulnIds.map(vulnerabilityId => ({
    name: 'analyze',
    data: { vulnerabilityId, scanId } as AiAnalysisJobData,
  }));
  await aiAnalysisQueue.addBulk(jobs);
  queueLogger.info({ count: jobs.length, scanId }, 'AI analysis jobs enqueued');
}
