// Bu modul AIReasoner ichiga birlashtirildi (reasoner.ts)
// Eski API ni saqlab qolish uchun stub

import { Vulnerability } from '../../db/models/vulnerability';

export interface CodeFix {
  language:    string;
  before:      string;
  after:       string;
  explanation: string;
}

export class AIFixGenerator {
  // Endi AIReasoner.analyze() ichida code_fix ham qaytariladi
  // Bu class faqat backward compatibility uchun qoldirilgan
  static async generate(_vuln: Vulnerability): Promise<{ code_fix: CodeFix | null }> {
    return { code_fix: null }; // AIReasoner.analyze() dan olinadi
  }
}
