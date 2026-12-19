import type { WorkflowTemplate } from '../types';

export const DEFAULT_WORKFLOW_TEMPLATES: WorkflowTemplate[] = [
  {
    id: 'video-info',
    fileName: 'WorldCup2018YouTube_VideoInformation_Copy.otd',
    title: 'YouTube Video Information Scraper',
    summary:
      'Reference schema inferred from the filename WorldCup2018YouTube_VideoInformation_Copy.otd. The actual URLs, XPath rules, and wait timers inside the .otd file are encrypted by Octoparse and cannot be extracted without Octoparse Desktop.',
    targetPattern: 'https://www.youtube.com/watch?v={videoId}',
    paginationStrategy: 'Loop over a list of YouTube video URLs',
    rateLimitNote: 'Standard 1–3s page load wait recommended before reading dynamic counters.',
    fields: [
      {
        id: 'vi-1',
        name: 'video_id',
        type: 'text',
        exampleSelector: 'URL parameter ?v=',
        description: 'Unique 11-character YouTube video identifier',
      },
      {
        id: 'vi-2',
        name: 'title',
        type: 'text',
        exampleSelector: 'h1.ytd-watch-metadata yt-formatted-string',
        description: 'Video title displayed beneath the player',
      },
      {
        id: 'vi-3',
        name: 'channel_name',
        type: 'text',
        exampleSelector: '#owner #channel-name a',
        description: 'Uploader channel display name',
      },
      {
        id: 'vi-4',
        name: 'view_count',
        type: 'number',
        exampleSelector: '#info-container #info span:first-child',
        description: 'Total reported views at crawl time',
      },
      {
        id: 'vi-5',
        name: 'like_count',
        type: 'number',
        exampleSelector: 'like-button-view-model button',
        description: 'Total likes displayed on the action bar',
      },
      {
        id: 'vi-6',
        name: 'published_at',
        type: 'datetime',
        exampleSelector: '#info-container #info span:nth-child(3)',
        description: 'Video publication date string',
      },
    ],
  },
  {
    id: 'comments',
    fileName: 'Worldcup2018YouTube_Comment_Copy.otd',
    title: 'YouTube Comment Thread Scraper',
    summary:
      'Reference schema inferred from the filename Worldcup2018YouTube_Comment_Copy.otd. Exact scroll depth, XPath expressions, and reply expansion settings are encrypted inside the binary .otd archive.',
    targetPattern: 'https://www.youtube.com/watch?v={videoId}#comments',
    paginationStrategy: 'Infinite scroll down until no new comment nodes load',
    rateLimitNote: 'Scroll in increments with AJAX wait timeout to load lazy comment batches.',
    fields: [
      {
        id: 'cm-1',
        name: 'video_id',
        type: 'text',
        exampleSelector: 'URL parameter ?v=',
        description: 'Parent YouTube video identifier for joining with video info',
      },
      {
        id: 'cm-2',
        name: 'author',
        type: 'text',
        exampleSelector: 'ytd-comment-thread-renderer #author-text',
        description: 'Commenter handle or display name',
      },
      {
        id: 'cm-3',
        name: 'comment_text',
        type: 'text',
        exampleSelector: 'ytd-comment-thread-renderer #content-text',
        description: 'Plain text content of the comment body',
      },
      {
        id: 'cm-4',
        name: 'like_count',
        type: 'number',
        exampleSelector: 'ytd-comment-action-buttons-renderer #vote-count-middle',
        description: 'Thumbs-up count recorded on the comment',
      },
      {
        id: 'cm-5',
        name: 'published_relative',
        type: 'text',
        exampleSelector: 'ytd-comment-thread-renderer .published-time-text',
        description: 'Relative timestamp shown next to the author name',
      },
      {
        id: 'cm-6',
        name: 'reply_count',
        type: 'number',
        exampleSelector: '#more-replies #text',
        description: 'Number of nested replies under the top-level comment',
      },
    ],
  },
];
