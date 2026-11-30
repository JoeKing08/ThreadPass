export class CommitConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CommitConflictError';
  }
}

export class TransactionContractError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransactionContractError';
  }
}
